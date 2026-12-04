package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/operation"
	"mydocker/internal/server"
	"mydocker/internal/state"
	"mydocker/pkg/client"
)

// eventWatchQuery restricts watch tests to committed event reads; other query
// methods deliberately remain unavailable so polling cannot observe workloads.
type eventWatchQuery struct {
	queryService
	read func(context.Context, state.EventSequence, int) ([]operation.Event, error)
}

// ListEvents returns a controlled durable suffix without holding a transaction
// over the simulated pause or dispatching any lifecycle mutation.
func (query eventWatchQuery) ListEvents(ctx context.Context, after state.EventSequence, limit int) ([]operation.Event, error) {
	return query.read(ctx, after, limit)
}

// eventWatchFacts obtains validated operation facts from the real pure
// lifecycle coordinator instead of inventing incomplete public event values.
func eventWatchFacts(t *testing.T) []operation.Event {
	t.Helper()
	coordinator, _ := seededCoordinator(t)
	events, err := coordinator.ListEvents(context.Background(), 0, 100)
	if err != nil || len(events) < 3 {
		t.Fatalf("event fixture: %v %v", events, err)
	}
	return events
}

// TestWatchEventsBoundedBudgetAndFinalRead verifies deterministic pauses and
// captures a newly committed page at the boundary rather than returning stale
// emptiness; lookahead is excluded from the returned durable cursor.
func TestWatchEventsBoundedBudgetAndFinalRead(t *testing.T) {
	facts := eventWatchFacts(t)
	for _, publish := range []bool{false, true} {
		t.Run(fmt.Sprint(publish), func(t *testing.T) {
			clock := &fakeObservationClock{}
			reads := 0
			service := &Service{queries: eventWatchQuery{read: func(_ context.Context, after state.EventSequence, limit int) ([]operation.Event, error) {
				reads++
				if after != facts[0].Sequence || limit != 2 {
					t.Fatalf("read position=%d limit=%d", after, limit)
				}
				if publish && len(clock.waits) == 3 {
					return facts[1:3], nil
				}
				return nil, nil
			}}}
			response, err := service.watchEvents(context.Background(), v1.RequestContext{RequestID: "watch"}, v1.WatchEventsRequest{AfterSequence: uint64(facts[0].Sequence), Limit: 1, WaitMilliseconds: 110}, clock)
			if err != nil || reads != 4 || !reflect.DeepEqual(clock.waits, []time.Duration{50 * time.Millisecond, 50 * time.Millisecond, 10 * time.Millisecond}) {
				t.Fatalf("response=%+v err=%v reads=%d waits=%v", response, err, reads, clock.waits)
			}
			want := uint64(facts[0].Sequence)
			if publish {
				want = uint64(facts[1].Sequence)
			}
			if (len(response.Events) == 1) != publish || response.HasMore != publish || response.NextResumeToken != v1.NewResumeToken(want) {
				t.Fatalf("cursor/page did not preserve observed facts: %+v", response)
			}
		})
	}
}

// TestWatchEventsImmediateAndInvalidObservations checks immediate reads, the
// retained-prefix exception, broken query boundaries and unavailable wiring.
func TestWatchEventsImmediateAndInvalidObservations(t *testing.T) {
	facts := eventWatchFacts(t)
	for _, test := range []struct {
		name   string
		after  uint64
		events []operation.Event
		err    error
		code   v1.ErrorCode
	}{
		{name: "empty"},
		{name: "retained suffix", events: facts[1:2]},
		{name: "ordinary page", after: uint64(facts[0].Sequence), events: facts[1:2]},
		{name: "gap", after: uint64(facts[0].Sequence), events: facts[2:3], code: v1.CodeInternal},
		{name: "too many", events: facts[:3], code: v1.CodeInternal},
		{name: "resume lost", err: state.ErrEventResumeGap, code: v1.CodeResumeGap},
		{name: "read failed", err: errors.New("injected event read failure"), code: v1.CodeInternal},
	} {
		t.Run(test.name, func(t *testing.T) {
			clock := &fakeObservationClock{}
			service := &Service{queries: eventWatchQuery{read: func(context.Context, state.EventSequence, int) ([]operation.Event, error) {
				return test.events, test.err
			}}}
			response, err := service.watchEvents(context.Background(), v1.RequestContext{RequestID: "watch"}, v1.WatchEventsRequest{AfterSequence: test.after, Limit: 1}, clock)
			if test.code != "" {
				var typed *v1.Error
				if !errors.As(err, &typed) || typed.Code != test.code || len(response.Events) != 0 {
					t.Fatalf("response=%+v error=%v", response, err)
				}
			} else if err != nil || len(response.Events) != len(test.events) {
				t.Fatalf("response=%+v error=%v", response, err)
			}
			if len(clock.waits) != 0 {
				t.Fatal("immediate query waited")
			}
		})
	}
	_, err := (&Service{}).WatchEvents(context.Background(), v1.RequestContext{RequestID: "watch"}, v1.WatchEventsRequest{Limit: 1})
	assertV1Error(t, err, v1.CodeUnavailable, false)
}

// TestWatchEventsCancellationWinsOverPublishedFacts proves canceled observers
// do not receive a success page, even if the same read returned committed data.
func TestWatchEventsCancellationWinsOverPublishedFacts(t *testing.T) {
	facts := eventWatchFacts(t)
	for _, boundary := range []string{"before", "read", "pause", "deadline"} {
		t.Run(boundary, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if boundary == "before" {
				cancel()
			}
			clock := &fakeObservationClock{pause: func(context.Context) error {
				if boundary == "deadline" {
					return context.DeadlineExceeded
				}
				cancel()
				return ctx.Err()
			}}
			service := &Service{queries: eventWatchQuery{read: func(context.Context, state.EventSequence, int) ([]operation.Event, error) {
				if boundary == "before" {
					t.Fatal("canceled observer read state")
				}
				if boundary == "read" {
					cancel()
					return facts[:1], nil
				}
				return nil, nil
			}}}
			response, err := service.watchEvents(ctx, v1.RequestContext{RequestID: "watch"}, v1.WatchEventsRequest{Limit: 1, WaitMilliseconds: 10000}, clock)
			code := v1.CodeCanceled
			if boundary == "deadline" {
				code = v1.CodeDeadlineExceeded
			}
			var typed *v1.Error
			if !errors.As(err, &typed) || typed.Code != code || len(response.Events) != 0 {
				t.Fatalf("response=%+v error=%v", response, err)
			}
		})
	}
}

// appendWatchSandboxIntent creates only a durable abstract lifecycle intent,
// supplying real new events without any provider or privileged host effects.
func appendWatchSandboxIntent(t *testing.T, coordinator *lifecycle.Coordinator, index int) {
	t.Helper()
	_, err := coordinator.BeginSandboxCreate(context.Background(), lifecycle.SandboxCreateRequest{OperationID: operation.OperationID(fmt.Sprintf("watch-op-%d", index)), SandboxID: domain.SandboxID(fmt.Sprintf("watch-sandbox-%d", index)), Spec: domain.SandboxSpec{Network: domain.NetworkIntent{Mode: "none"}}})
	if err != nil {
		t.Fatal(err)
	}
}

// TestWatchEventsRetentionGapDuringPause uses real retained state to prove a
// slow watcher cannot silently skip a suffix discarded while it was waiting.
func TestWatchEventsRetentionGapDuringPause(t *testing.T) {
	policy := state.DefaultRetentionPolicy()
	policy.EventLimit = 2
	store, err := state.NewMemoryStoreWithRetention(policy)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := lifecycle.NewCoordinator(store)
	if err != nil {
		t.Fatal(err)
	}
	appendWatchSandboxIntent(t, coordinator, 0)
	service := &Service{queries: coordinator}
	initial, err := service.WatchEvents(context.Background(), v1.RequestContext{RequestID: "first"}, v1.WatchEventsRequest{Limit: 500})
	if err != nil || len(initial.Events) == 0 {
		t.Fatalf("initial=%+v err=%v", initial, err)
	}
	after, _ := v1.ParseResumeToken(initial.NextResumeToken)
	clock := &fakeObservationClock{pause: func(context.Context) error {
		for index := 1; index <= 3; index++ {
			appendWatchSandboxIntent(t, coordinator, index)
		}
		return nil
	}}
	_, err = service.watchEvents(context.Background(), v1.RequestContext{RequestID: "slow"}, v1.WatchEventsRequest{AfterSequence: after, Limit: 1, WaitMilliseconds: 10000}, clock)
	assertV1Error(t, err, v1.CodeResumeGap, false)
	if len(clock.waits) != 1 {
		t.Fatalf("gap did not stop polling: %v", clock.waits)
	}
}

// TestWatchEventsFileStoreReopenThroughPublicUDS preserves an original cursor
// across daemon instances and confirms that observing retained and empty pages
// does not rewrite state or create a persisted subscription.
func TestWatchEventsFileStoreReopenThroughPublicUDS(t *testing.T) {
	path := secureDaemonStatePath(t)
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := lifecycle.NewCoordinator(store)
	if err != nil {
		t.Fatal(err)
	}
	appendWatchSandboxIntent(t, coordinator, 0)
	appendWatchSandboxIntent(t, coordinator, 1)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cursor v1.ResumeToken
	for index := 0; index < 3; index++ {
		store, err := state.NewFileStore(path)
		if err != nil {
			t.Fatal(err)
		}
		coordinator, err := lifecycle.NewCoordinator(store)
		if err != nil {
			t.Fatal(err)
		}
		page := watchEventsThroughUDS(t, &Service{queries: coordinator}, cursor)
		if index < 2 && (len(page.Events) != 1 || page.Events[0].Sequence != uint64(index+1)) {
			t.Fatalf("reopened page=%+v", page)
		}
		if index == 2 && (len(page.Events) != 0 || page.NextResumeToken != cursor || page.HasMore) {
			t.Fatalf("empty page lost cursor: %+v", page)
		}
		cursor = page.NextResumeToken
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("watch modified state: %v", err)
		}
	}
}

// watchEventsThroughUDS exercises the production adapter, server and client in
// a short private socket path while each caller owns its reopened state store.
func watchEventsThroughUDS(t *testing.T, service *Service, after v1.ResumeToken) v1.EventListResponse {
	t.Helper()
	directory, err := os.MkdirTemp("", "md-watch-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	socket := filepath.Join(directory, "api.sock")
	transport, err := server.New(server.Config{SocketPath: socket}, service)
	if err != nil {
		t.Fatal(err)
	}
	if err := transport.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := transport.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	}()
	api, err := client.New(client.Config{SocketPath: socket, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer api.CloseIdleConnections()
	page, err := api.WatchEvents(context.Background(), after, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	return page
}
