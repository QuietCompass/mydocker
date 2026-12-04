package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/domain"
	"mydocker/internal/lifecycle"
	"mydocker/internal/logstore"
	"mydocker/internal/server"
	"mydocker/internal/state"
	"mydocker/pkg/client"
)

// observationQuery isolates the only query allowed during waiting; any unrelated dependency access fails the test immediately.
type observationQuery struct {
	queryService
	read func(context.Context, domain.ContainerID) (domain.ContainerAttempt, error)
}

// GetContainer delegates one authoritative snapshot read to a controlled fixture.
func (query observationQuery) GetContainer(ctx context.Context, id domain.ContainerID) (domain.ContainerAttempt, error) {
	return query.read(ctx, id)
}

// fakeObservationClock advances only when the algorithm pauses, allowing deadline tests without wall-clock thresholds.
type fakeObservationClock struct {
	now   time.Time
	waits []time.Duration
	pause func(context.Context) error
}

// Now returns the fixture's deterministic observation instant.
func (clock *fakeObservationClock) Now() time.Time { return clock.now }

// Wait advances the simulated budget and optionally publishes a state change or cancellation.
func (clock *fakeObservationClock) Wait(ctx context.Context, delay time.Duration) error {
	clock.waits = append(clock.waits, delay)
	clock.now = clock.now.Add(delay)
	if clock.pause != nil {
		return clock.pause(ctx)
	}
	return ctx.Err()
}

// stoppedObservationPair uses domain transitions to produce a valid terminal fixture without a real child process.
func stoppedObservationPair(t *testing.T, pair domain.ContainerAttempt, unknown bool) domain.ContainerAttempt {
	t.Helper()
	pair = pair.Clone()
	outcome := domain.NotApplicableOutcome()
	if unknown {
		outcome = domain.UnknownOutcome(domain.EvidenceUnknown)
		if err := pair.UpsertCondition(domain.Condition{Type: domain.ConditionOutcomeUnknown, Reason: "ObservationUnavailable"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := pair.Transition(domain.AttemptStopped, outcome); err != nil {
		t.Fatal(err)
	}
	return pair
}

// TestWaitContainerUsesFinalDurableSnapshotAndBoundedBudget verifies exact pauses, terminal updates, and immediate reads without invoking a mutator.
func TestWaitContainerUsesFinalDurableSnapshotAndBoundedBudget(t *testing.T) {
	_, created := seededCoordinator(t)
	for _, terminal := range []bool{false, true} {
		t.Run(map[bool]string{false: "pending", true: "terminal at deadline"}[terminal], func(t *testing.T) {
			pair := created.Clone()
			calls := 0
			clock := &fakeObservationClock{}
			clock.pause = func(context.Context) error {
				if terminal && len(clock.waits) == 3 {
					pair = stoppedObservationPair(t, pair, true)
				}
				return nil
			}
			service := &Service{queries: observationQuery{read: func(_ context.Context, id domain.ContainerID) (domain.ContainerAttempt, error) {
				calls++
				if id != pair.Container.ID {
					t.Fatal(id)
				}
				return pair.Clone(), nil
			}}}
			response, err := service.waitContainer(context.Background(), v1.RequestContext{RequestID: "request"}, v1.WaitContainerRequest{ContainerID: "container-1", AttemptID: "attempt-1", WaitMilliseconds: 110}, clock)
			if err != nil || response.Satisfied != terminal || calls != 4 || !reflect.DeepEqual(clock.waits, []time.Duration{50 * time.Millisecond, 50 * time.Millisecond, 10 * time.Millisecond}) {
				t.Fatalf("response=%#v error=%v reads=%d waits=%v", response, err, calls, clock.waits)
			}
			if terminal && response.Container.Status.Outcome.Presence != "unknown" {
				t.Fatal("lost unknown outcome")
			}
		})
	}
	for _, unknown := range []bool{false, true} {
		pair := stoppedObservationPair(t, created, unknown)
		clock := &fakeObservationClock{}
		service := &Service{queries: observationQuery{read: func(context.Context, domain.ContainerID) (domain.ContainerAttempt, error) { return pair.Clone(), nil }}}
		response, err := service.waitContainer(context.Background(), v1.RequestContext{RequestID: "request"}, v1.WaitContainerRequest{ContainerID: "container-1", AttemptID: "attempt-1", WaitMilliseconds: 10000}, clock)
		if err != nil || !response.Satisfied || len(clock.waits) != 0 {
			t.Fatalf("terminal immediate=%#v %v", response, err)
		}
	}
}

// TestWaitContainerRejectsIdentityAndReadFailures preserves absence and unavailable state rather than manufacturing terminal success.
func TestWaitContainerRejectsIdentityAndReadFailures(t *testing.T) {
	_, pair := seededCoordinator(t)
	for name, test := range map[string]struct {
		input     v1.WaitContainerRequest
		readError error
		code      v1.ErrorCode
		reads     int
	}{
		"attempt mismatch":   {v1.WaitContainerRequest{ContainerID: "container-1", AttemptID: "attempt-2"}, nil, v1.CodeFailedPrecondition, 1},
		"container mismatch": {v1.WaitContainerRequest{ContainerID: "other-container", AttemptID: "attempt-1"}, nil, v1.CodeInternal, 1},
		"deleted":            {v1.WaitContainerRequest{ContainerID: "container-1", AttemptID: "attempt-1"}, state.ErrNotFound, v1.CodeNotFound, 1},
		"read failed":        {v1.WaitContainerRequest{ContainerID: "container-1", AttemptID: "attempt-1"}, errors.New("injected store read failure"), v1.CodeInternal, 1},
		"invalid budget":     {v1.WaitContainerRequest{ContainerID: "container-1", AttemptID: "attempt-1", WaitMilliseconds: 10001}, nil, v1.CodeInvalidArgument, 0},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			service := &Service{queries: observationQuery{read: func(context.Context, domain.ContainerID) (domain.ContainerAttempt, error) {
				calls++
				return pair.Clone(), test.readError
			}}}
			_, err := service.WaitContainer(context.Background(), v1.RequestContext{RequestID: "request"}, test.input)
			assertV1Error(t, err, test.code, false)
			if calls != test.reads {
				t.Fatalf("reads=%d", calls)
			}
		})
	}
}

// TestWaitContainerCancellationWinsOverConcurrentTerminal checks cancellation before lookup, during lookup, and during polling without a workload mutation boundary.
func TestWaitContainerCancellationWinsOverConcurrentTerminal(t *testing.T) {
	_, pair := seededCoordinator(t)
	for _, point := range []string{"before", "read", "pause"} {
		t.Run(point, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reads := 0
			clock := &fakeObservationClock{}
			if point == "before" {
				cancel()
			}
			clock.pause = func(context.Context) error { cancel(); return ctx.Err() }
			service := &Service{queries: observationQuery{read: func(context.Context, domain.ContainerID) (domain.ContainerAttempt, error) {
				reads++
				if point == "read" {
					cancel()
					return stoppedObservationPair(t, pair, false), nil
				}
				return pair.Clone(), nil
			}}}
			_, err := service.waitContainer(ctx, v1.RequestContext{RequestID: "request"}, v1.WaitContainerRequest{ContainerID: "container-1", AttemptID: "attempt-1", WaitMilliseconds: 100}, clock)
			assertV1Error(t, err, v1.CodeCanceled, false)
			if point == "before" && reads != 0 {
				t.Fatalf("canceled request read %d times", reads)
			}
		})
	}
}

// TestWaitContainerConcurrentReadersFinishIndependently permits concurrent exact-Attempt observations and releases every canceled wait without serializing lifecycle operations.
func TestWaitContainerConcurrentReadersFinishIndependently(t *testing.T) {
	_, pair := seededCoordinator(t)
	const count = 24
	ready := make(chan struct{}, count)
	results := make(chan error, count)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	service := &Service{queries: observationQuery{read: func(context.Context, domain.ContainerID) (domain.ContainerAttempt, error) { return pair.Clone(), nil }}}
	var group sync.WaitGroup
	for index := 0; index < count; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			clock := &fakeObservationClock{pause: func(ctx context.Context) error { ready <- struct{}{}; <-ctx.Done(); return ctx.Err() }}
			_, err := service.waitContainer(ctx, v1.RequestContext{RequestID: "request"}, v1.WaitContainerRequest{ContainerID: "container-1", AttemptID: "attempt-1", WaitMilliseconds: 10000}, clock)
			results <- err
		}()
	}
	for index := 0; index < count; index++ {
		<-ready
	}
	cancel()
	group.Wait()
	close(results)
	for err := range results {
		assertV1Error(t, err, v1.CodeCanceled, false)
	}
}

// TestCapabilitiesReflectQueryAndLogWiring advertises only implemented read boundaries and returns independent lists to callers.
func TestCapabilitiesReflectQueryAndLogWiring(t *testing.T) {
	coordinator, _ := seededCoordinator(t)
	for _, test := range []struct {
		service *Service
		names   []string
	}{{&Service{}, nil}, {&Service{logs: NewLogRegistry()}, nil}, {&Service{queries: coordinator}, []string{"attempt.wait", "events.page", "events.watch", "sandbox.wait"}}, {&Service{queries: coordinator, logs: NewLogRegistry()}, []string{"attempt.wait", "events.page", "events.watch", "logs.page", "sandbox.wait"}}} {
		response, err := test.service.Capabilities(context.Background(), v1.RequestContext{RequestID: "request"}, v1.GetCapabilitiesRequest{})
		if err != nil || response.Validate() != nil {
			t.Fatalf("capabilities=%#v %v", response, err)
		}
		var names []string
		for _, entry := range response.Capabilities {
			names = append(names, entry.Name)
		}
		if !reflect.DeepEqual(names, test.names) {
			t.Fatalf("capabilities=%v want %v", names, test.names)
		}
		response.APIVersions[0] = "v99"
		again, _ := test.service.Capabilities(context.Background(), v1.RequestContext{RequestID: "request"}, v1.GetCapabilitiesRequest{})
		if again.APIVersions[0] != "v1" {
			t.Fatal("response aliases service")
		}
	}
}

// TestQuotaCapabilitiesRequireExactReadDependencies checks independent legacy/quota locators and rejects incomplete wiring before querying state or artifacts.
func TestQuotaCapabilitiesRequireExactReadDependencies(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	registry, err := NewRuntimeLogRegistry(root)
	if err != nil {
		t.Fatal(err)
	}
	queries := completionTestQuery{read: func(context.Context, domain.ContainerID) (lifecycle.ContainerOutputAuthority, error) {
		t.Fatal("discovery or unavailable reads accessed state")
		return lifecycle.ContainerOutputAuthority{}, nil
	}}
	for _, test := range []struct {
		name       string
		queries    queryService
		logs       LogAccess
		completion bool
		quota      bool
	}{
		{name: "no state", logs: registry},
		{name: "legacy query", queries: observationQuery{}, logs: registry},
		{name: "no logs", queries: queries},
		{name: "memory registry", queries: queries, logs: NewLogRegistry()},
		{name: "nil registry", queries: queries, logs: (*LogRegistry)(nil)},
		{name: "legacy logs only", queries: queries, logs: struct{ LogAccess }{registry}},
		{name: "completion only", queries: queries, logs: struct {
			LogAccess
			logCompletionLocator
		}{registry, registry}, completion: true},
		{name: "quota only", queries: queries, logs: struct {
			LogAccess
			quotaLogLocator
		}{registry, registry}, quota: true},
		{name: "all output reads", queries: queries, logs: registry, completion: true, quota: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &Service{queries: test.queries, logs: test.logs}
			response, err := service.Capabilities(context.Background(), v1.RequestContext{RequestID: "discovery"}, v1.GetCapabilitiesRequest{})
			if err != nil || response.Validate() != nil {
				t.Fatalf("discovery=%+v error=%v", response, err)
			}
			found := make(map[string]uint32)
			for _, capability := range response.Capabilities {
				found[capability.Name] = capability.Revision
			}
			for _, expected := range []struct {
				name string
				on   bool
			}{{v1.CapabilityLogsCompletion, test.completion}, {v1.CapabilityQuotaLogsPage, test.quota}, {v1.CapabilityQuotaLogsCompletion, test.quota}} {
				want := uint32(0)
				if expected.on {
					want = 1
				}
				if found[expected.name] != want {
					t.Fatalf("%s revision=%d want=%d", expected.name, found[expected.name], want)
				}
			}
			if !test.quota {
				_, err := service.QuotaLogs(context.Background(), v1.RequestContext{RequestID: "page"}, quotaPageRequest(""))
				assertV1Error(t, err, v1.CodeUnavailable, false)
				_, err = service.GetQuotaLogCompletion(context.Background(), v1.RequestContext{RequestID: "completion"}, completionRequest())
				assertV1Error(t, err, v1.CodeUnavailable, false)
			}
		})
	}
}

// TestQuotaCapabilitiesUsePublicUDSClient discovers production-backed quota routes and reads byte-exact output and final status without any workload or privileged resource.
func TestQuotaCapabilitiesUsePublicUDSClient(t *testing.T) {
	fixture := newQuotaReadFixture(t)
	payload := []byte{0, 255, 'a', '\n'}
	if _, err := fixture.writer.Consume(logstore.StreamStdout, payload); err != nil {
		t.Fatal(err)
	}
	finalizeQuotaFixture(t, fixture)
	service := completionServiceFixture(fixture)
	directory, err := os.MkdirTemp("", "md-quota-discovery-")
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
			t.Errorf("shutdown quota discovery server: %v", err)
		}
	}()
	api, err := client.New(client.Config{SocketPath: socket, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer api.CloseIdleConnections()
	capabilities, err := api.Capabilities(context.Background())
	want := v1.CapabilitiesResponse{SchemaVersion: 1, APIVersions: []string{"v1"}, Capabilities: []v1.Capability{
		{Name: "attempt.wait", Revision: 1}, {Name: "events.page", Revision: 1},
		{Name: "events.watch", Revision: 1},
		{Name: "logs.page", Revision: 1}, {Name: "logs.completion", Revision: 1},
		{Name: "logs.quota.page", Revision: 1}, {Name: "logs.quota.completion", Revision: 1},
	}}
	if err != nil || !reflect.DeepEqual(capabilities, want) {
		t.Fatalf("capabilities=%+v want=%+v error=%v", capabilities, want, err)
	}
	page, err := api.QuotaLogs(context.Background(), "container-1", "attempt-1", "", 1)
	if err != nil || len(page.Frames) != 1 || !bytes.Equal(page.Frames[0].Payload, payload) || page.Status.State != v1.QuotaLogFinalComplete || page.HasMore {
		t.Fatalf("quota page=%+v error=%v", page, err)
	}
	completion, err := api.GetQuotaLogCompletion(context.Background(), "container-1", "attempt-1")
	if err != nil || !reflect.DeepEqual(completion.Status, page.Status) {
		t.Fatalf("quota completion=%+v page=%+v error=%v", completion, page.Status, err)
	}
	_, err = api.GetLogCompletion(context.Background(), "container-1", "attempt-1")
	var remote *client.RemoteError
	if !errors.As(err, &remote) || remote.Envelope.Error.Code != v1.CodeFailedPrecondition || remote.Envelope.Error.Field != "logs.quota" {
		t.Fatalf("quota attempt accepted by legacy completion: %v", err)
	}
}

// TestWaitContainerRechecksIdentityAndErrorsAfterEveryPause refuses disappearance, replacement, or failed reads that occur while an earlier pending snapshot was being watched.
func TestWaitContainerRechecksIdentityAndErrorsAfterEveryPause(t *testing.T) {
	_, pair := seededCoordinator(t)
	for _, kind := range []string{"replacement", "deleted", "read failure"} {
		t.Run(kind, func(t *testing.T) {
			clock := &fakeObservationClock{}
			service := &Service{queries: observationQuery{read: func(context.Context, domain.ContainerID) (domain.ContainerAttempt, error) {
				if len(clock.waits) == 0 {
					return pair.Clone(), nil
				}
				switch kind {
				case "replacement":
					changed := pair.Clone()
					changed.Attempt.ID = "new-attempt"
					changed.Container.AttemptID = "new-attempt"
					return changed, nil
				case "deleted":
					return domain.ContainerAttempt{}, state.ErrNotFound
				default:
					return domain.ContainerAttempt{}, errors.New("injected read failure")
				}
			}}}
			_, err := service.waitContainer(context.Background(), v1.RequestContext{RequestID: "request"}, v1.WaitContainerRequest{ContainerID: "container-1", AttemptID: "attempt-1", WaitMilliseconds: 10000}, clock)
			code := map[string]v1.ErrorCode{"replacement": v1.CodeFailedPrecondition, "deleted": v1.CodeNotFound, "read failure": v1.CodeInternal}[kind]
			assertV1Error(t, err, code, false)
			if len(clock.waits) != 1 {
				t.Fatalf("continued after invalid read: %v", clock.waits)
			}
		})
	}
}

// TestWaitContainerRunningUnknownIdentityIsNotTerminal preserves the durable running phase even when the supervisor is temporarily unobservable.
func TestWaitContainerRunningUnknownIdentityIsNotTerminal(t *testing.T) {
	_, pair := seededCoordinator(t)
	if err := pair.Transition(domain.AttemptRunning, domain.PendingOutcome()); err != nil {
		t.Fatal(err)
	}
	if err := pair.UpsertCondition(domain.Condition{Type: domain.ConditionProcessIdentityUnknown, Reason: "SupervisorObservationUnavailable"}); err != nil {
		t.Fatal(err)
	}
	service := &Service{queries: observationQuery{read: func(context.Context, domain.ContainerID) (domain.ContainerAttempt, error) { return pair.Clone(), nil }}}
	response, err := service.WaitContainer(context.Background(), v1.RequestContext{RequestID: "request"}, v1.WaitContainerRequest{ContainerID: "container-1", AttemptID: "attempt-1"})
	if err != nil || response.Satisfied || response.Container.Status.Phase != "running" {
		t.Fatalf("running unavailable=%#v %v", response, err)
	}
}

// TestWaitContainerFileStoreReopenPreservesTerminalWithoutWrites proves durability comes from the retained aggregate, with no subscription, new operation, or state migration caused by waiting.
func TestWaitContainerFileStoreReopenPreservesTerminalWithoutWrites(t *testing.T) {
	coordinator, pair := seededCoordinator(t)
	sandbox, err := coordinator.GetSandbox(context.Background(), pair.Container.SandboxID)
	if err != nil {
		t.Fatal(err)
	}
	pair = stoppedObservationPair(t, pair, true)
	// This independent fixture has no copied operation/event history; clear both
	// halves of the diagnostic projection before its first durable insertion.
	pair.Attempt.LastObservation = domain.LifecycleObservation{}
	pair.Container.Status.LastObservation = domain.LifecycleObservation{}
	sandbox.Status.LastObservation = domain.LifecycleObservation{}
	path := secureDaemonStatePath(t)
	store, err := state.NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	err = store.Update(context.Background(), func(tx state.Tx) error {
		if _, err := tx.PutSandbox(state.NewSandboxRecord(sandbox), 0); err != nil {
			return err
		}
		_, err := tx.PutContainerAttempt(state.NewContainerAttemptRecord(pair), 0)
		return err
	})
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 2; index++ {
		reopened, err := state.NewFileStore(path)
		if err != nil {
			t.Fatal(err)
		}
		queries, err := lifecycle.NewCoordinator(reopened)
		if err != nil {
			t.Fatal(err)
		}
		service := &Service{queries: queries}
		response, err := service.WaitContainer(context.Background(), v1.RequestContext{RequestID: "request"}, v1.WaitContainerRequest{ContainerID: "container-1", AttemptID: "attempt-1", WaitMilliseconds: 10000})
		if err != nil || !response.Satisfied || response.Container.Status.Outcome.Presence != "unknown" {
			t.Fatalf("reopen wait=%#v %v", response, err)
		}
		public := waitThroughPublicUDS(t, service)
		publicJSON, publicErr := json.Marshal(public)
		expectedJSON, expectedErr := json.Marshal(response)
		if publicErr != nil || expectedErr != nil || !bytes.Equal(publicJSON, expectedJSON) {
			t.Fatalf("public reopen response differs: %s != %s (%v, %v)", publicJSON, expectedJSON, publicErr, expectedErr)
		}
		if err := reopened.Close(); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("wait changed state bytes: %v", err)
		}
	}
}

// waitThroughPublicUDS checks the complete daemon transport and client path against a reopened durable store, using only a private temporary local socket.
func waitThroughPublicUDS(t *testing.T, service *Service) v1.WaitContainerResponse {
	t.Helper()
	directory, err := os.MkdirTemp("", "md-wait-")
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
			t.Errorf("shutdown observation server: %v", err)
		}
	}()
	api, err := client.New(client.Config{SocketPath: socket, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer api.CloseIdleConnections()
	response, err := api.WaitContainer(context.Background(), "container-1", "attempt-1", 10000)
	if err != nil {
		t.Fatal(err)
	}
	return response
}
