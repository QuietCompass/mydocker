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

// TestExecutorStageProjection verifies the public operation/event vocabulary
// accepts every Executor birth checkpoint while stripping private receipt details. This is a schema
// fixture derived from pure lifecycle facts, not evidence of kernel admission.
func TestExecutorStageProjection(t *testing.T) {
	for _, stage := range []operation.Stage{operation.StageExecutorNewborn, operation.StageExecutorNamespaces, operation.StageExecutorNamespacePin} {
		t.Run(string(stage), func(t *testing.T) {
			coordinator, _ := seededCoordinator(t)
			value, err := coordinator.GetOperation(context.Background(), "op-container-create")
			if err != nil {
				t.Fatal(err)
			}
			value.State = operation.StateRunning
			value.Stage = stage
			value.Result = operation.ResultPending
			value.Response = nil
			projected, err := projectOperation(value)
			if err != nil {
				t.Fatal(err)
			}
			if err := (v1.OperationResponse{Operation: projected}).Validate(); err != nil {
				t.Fatalf("public operation rejected executor_newborn: %v", err)
			}
			if projected.Stage != string(stage) || projected.ID != string(value.ID) || len(projected.Response) != 0 {
				t.Fatalf("operation projection lost stage or exposed private data: %+v", projected)
			}
			fact := executorStageFact(t, stage)
			event, err := projectEvent(fact)
			if err != nil {
				t.Fatal(err)
			}
			if err := event.Validate(); err != nil {
				t.Fatalf("public event rejected executor_newborn: %v", err)
			}
			if event.Stage != string(stage) || event.Sequence != uint64(fact.Sequence) || len(event.Details) != 0 {
				t.Fatalf("event projection lost stage or exposed private details: %+v", event)
			}
			projected.Stage = string(stage) + "_unknown"
			if err := projected.Validate(); err == nil {
				t.Fatal("public operation accepted an unknown stage")
			}
			event.Stage = string(stage) + "_unknown"
			if err := event.Validate(); err == nil {
				t.Fatal("public event accepted an unknown stage")
			}
		})
	}
}

// TestExecutorStageWatchThroughPublicUDS checks the real server/client watch
// decoder and resume cursor for each Executor birth checkpoint, including exact transport replay and
// an empty suffix. The controlled query supplies no kernel or admission proof.
func TestExecutorStageWatchThroughPublicUDS(t *testing.T) {
	for _, stage := range []operation.Stage{operation.StageExecutorNewborn, operation.StageExecutorNamespaces, operation.StageExecutorNamespacePin} {
		t.Run(string(stage), func(t *testing.T) {
			fact := executorStageFact(t, stage)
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
			if len(first.Events) != 1 || first.Events[0].Stage != string(stage) ||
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
		})
	}
}

// executorStageFact adapts a validated container-create event solely for
// projection tests and includes private details that must never reach clients.
func executorStageFact(t *testing.T, stage operation.Stage) operation.Event {
	t.Helper()
	for _, fact := range eventWatchFacts(t) {
		if fact.OperationID != "op-container-create" {
			continue
		}
		fact = fact.Clone()
		fact.Stage = stage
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
