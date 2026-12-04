package server

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	apiclient "mydocker/pkg/client"
)

// watchEventsService isolates optional event observation from the legacy
// lifecycle fake, allowing transport tests to control pages and cancellation.
type watchEventsService struct {
	*fakeService
	watch func(context.Context, v1.RequestContext, v1.WatchEventsRequest) (v1.EventListResponse, error)
}

// WatchEvents returns only the configured read result, without delegating to
// a legacy mutation or taking ownership of a persistent subscription.
func (service *watchEventsService) WatchEvents(ctx context.Context, correlation v1.RequestContext, input v1.WatchEventsRequest) (v1.EventListResponse, error) {
	return service.watch(ctx, correlation, input)
}

// TestWatchEventsUDSUsesOriginalCursor verifies actual UDS/client transport,
// retained initial suffixes, empty timeout snapshots and full-width tokens.
func TestWatchEventsUDSUsesOriginalCursor(t *testing.T) {
	for _, fixture := range []struct {
		name  string
		after uint64
	}{{"initial", 0}, {"resumed", 40}, {"maximum", math.MaxUint64}} {
		t.Run(fixture.name, func(t *testing.T) {
			after := fixture.after
			calls := 0
			service := &watchEventsService{fakeService: newFakeService()}
			service.watch = func(_ context.Context, correlation v1.RequestContext, input v1.WatchEventsRequest) (v1.EventListResponse, error) {
				calls++
				if correlation.RequestID == "" || correlation.OperationID != "" || input != (v1.WatchEventsRequest{AfterSequence: after, Limit: 2, WaitMilliseconds: 10000}) {
					t.Errorf("unexpected observation: %#v %#v", correlation, input)
				}
				if after == math.MaxUint64 {
					return v1.EventListResponse{Events: []v1.Event{}, NextResumeToken: v1.NewResumeToken(after)}, nil
				}
				return v1.EventListResponse{Events: []v1.Event{newTestEvent(41), newTestEvent(42)}, NextResumeToken: v1.NewResumeToken(42), HasMore: true}, nil
			}
			_, client, _ := startTestServer(t, service, Config{})
			page, err := client.WatchEvents(context.Background(), v1.NewResumeToken(after), 2, 10000)
			if err != nil || calls != 1 || (after == math.MaxUint64) != (len(page.Events) == 0) {
				t.Fatalf("page=%#v calls=%d error=%v", page, calls, err)
			}
		})
	}
}

// TestWatchEventsStrictReadRejectsMalformedRequests ensures aliases, duplicate
// selectors, bodies, mutation IDs and unsupported methods never reach service.
func TestWatchEventsStrictReadRejectsMalformedRequests(t *testing.T) {
	service := &watchEventsService{fakeService: newFakeService(), watch: func(context.Context, v1.RequestContext, v1.WatchEventsRequest) (v1.EventListResponse, error) {
		t.Fatal("invalid request reached event watch service")
		return v1.EventListResponse{}, nil
	}}
	for _, fixture := range []struct {
		method, query, body, operation string
		status                         int
	}{
		{"GET", "", "", "", 400},
		{"GET", "?wait_ms=", "", "", 400},
		{"GET", "?wait_ms=01", "", "", 400},
		{"GET", "?wait_ms=-0", "", "", 400},
		{"GET", "?wait_ms=%2B1", "", "", 400},
		{"GET", "?wait_ms=-1", "", "", 400},
		{"GET", "?wait_ms=10001", "", "", 400},
		{"GET", "?wait_ms=1.0", "", "", 400},
		{"GET", "?wait_ms=0&wait_ms=0", "", "", 400},
		{"GET", "?wait_ms=0&limit=0", "", "", 400},
		{"GET", "?wait_ms=0&limit=01", "", "", 400},
		{"GET", "?wait_ms=0&limit=%2B1", "", "", 400},
		{"GET", "?wait_ms=0&limit=501", "", "", 400},
		{"GET", "?wait_ms=0&limit=1&limit=2", "", "", 400},
		{"GET", "?wait_ms=0&after=invalid", "", "", 400},
		{"GET", "?wait_ms=0&after=&after=", "", "", 400},
		{"GET", "?wait_ms=0&resume_token=", "", "", 400},
		{"GET", "?wait_ms=0&WAIT_MS=0", "", "", 400},
		{"GET", "?wait_ms=0&unknown=1", "", "", 400},
		{"GET", "?wait_ms=0&bad=%zz", "", "", 400},
		{"GET", "?wait_ms=0", "{}", "", 400},
		{"GET", "?wait_ms=0", "", "operation", 400},
		{"POST", "?wait_ms=0", "", "", 405},
		{"HEAD", "?wait_ms=0", "", "", 405},
	} {
		t.Run(fixture.method+fixture.query+fixture.body+fixture.operation, func(t *testing.T) {
			request := httptest.NewRequest(fixture.method, "/v1/events/watch"+fixture.query, strings.NewReader(fixture.body))
			request.Header.Set(v1.HeaderRequestID, "request")
			request.Header.Set(v1.HeaderOperationID, fixture.operation)
			writer := httptest.NewRecorder()
			(&Server{service: service}).ServeHTTP(writer, request)
			if writer.Code != fixture.status {
				t.Fatalf("status=%d body=%s", writer.Code, writer.Body)
			}
		})
	}
}

// TestWatchEventsDefaultLimitAndAbsentService preserves the existing page-size
// default and reports stable unavailability when optional wiring is absent.
func TestWatchEventsDefaultLimitAndAbsentService(t *testing.T) {
	service := &watchEventsService{fakeService: newFakeService(), watch: func(_ context.Context, _ v1.RequestContext, input v1.WatchEventsRequest) (v1.EventListResponse, error) {
		if input != (v1.WatchEventsRequest{Limit: 100}) {
			t.Fatalf("default read input=%#v", input)
		}
		return v1.EventListResponse{Events: []v1.Event{}}, nil
	}}
	request := httptest.NewRequest("GET", "/v1/events/watch?wait_ms=0", nil)
	request.Header.Set(v1.HeaderRequestID, "request")
	writer := httptest.NewRecorder()
	(&Server{service: service}).ServeHTTP(writer, request)
	if writer.Code != 200 {
		t.Fatalf("default request=%d %s", writer.Code, writer.Body)
	}
	_, client, _ := startTestServer(t, newFakeService(), Config{})
	_, err := client.WatchEvents(context.Background(), "", 1, 0)
	var remote *apiclient.RemoteError
	if !errors.As(err, &remote) || remote.StatusCode != 503 || remote.Envelope.Error.Code != v1.CodeUnavailable {
		t.Fatalf("missing optional service=%v", err)
	}
}

// TestWatchEventsRejectsMaliciousServicePages refuses invalid DTOs, oversized
// or skipped pages, token changes and a false has-more claim on a short page.
func TestWatchEventsRejectsMaliciousServicePages(t *testing.T) {
	for _, scenario := range []string{"dto", "oversized", "gap", "overlap", "token", "empty-token", "short-more"} {
		t.Run(scenario, func(t *testing.T) {
			page := v1.EventListResponse{Events: []v1.Event{newTestEvent(41)}, NextResumeToken: v1.NewResumeToken(41)}
			switch scenario {
			case "dto":
				page.Events[0].OperationID = ""
			case "oversized":
				page.Events = append(page.Events, newTestEvent(42), newTestEvent(43))
				page.NextResumeToken = v1.NewResumeToken(43)
			case "gap":
				page.Events[0].Sequence, page.NextResumeToken = 42, v1.NewResumeToken(42)
			case "overlap":
				page.Events[0].Sequence, page.NextResumeToken = 40, v1.NewResumeToken(40)
			case "token":
				page.NextResumeToken = v1.NewResumeToken(42)
			case "empty-token":
				page.Events = []v1.Event{}
			case "short-more":
				page.HasMore = true
			}
			service := &watchEventsService{fakeService: newFakeService(), watch: func(context.Context, v1.RequestContext, v1.WatchEventsRequest) (v1.EventListResponse, error) {
				return page, nil
			}}
			request := httptest.NewRequest("GET", "/v1/events/watch?wait_ms=0&limit=2&after="+string(v1.NewResumeToken(40)), nil)
			request.Header.Set(v1.HeaderRequestID, "request")
			writer := httptest.NewRecorder()
			(&Server{service: service}).ServeHTTP(writer, request)
			if writer.Code != 500 {
				t.Fatalf("malicious page status=%d body=%s", writer.Code, writer.Body)
			}
		})
	}
}

// TestWatchEventsCancellationWinsOverLatePage prevents a service snapshot from
// turning a canceled read into success and retains the existing retry advice.
func TestWatchEventsCancellationWinsOverLatePage(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	service := &watchEventsService{fakeService: newFakeService(), watch: func(context.Context, v1.RequestContext, v1.WatchEventsRequest) (v1.EventListResponse, error) {
		cancel()
		return v1.EventListResponse{Events: []v1.Event{}}, nil
	}}
	request := httptest.NewRequest("GET", "/v1/events/watch?wait_ms=0", nil).WithContext(ctx)
	request.Header.Set(v1.HeaderRequestID, "request")
	writer := httptest.NewRecorder()
	(&Server{service: service}).ServeHTTP(writer, request)
	var envelope v1.ErrorEnvelope
	if err := json.Unmarshal(writer.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if writer.Code != v1.HTTPStatus(v1.CodeCanceled) || envelope.Error.Code != v1.CodeCanceled || !envelope.Error.Retryable || envelope.OperationID != "" {
		t.Fatalf("canceled read status=%d envelope=%#v", writer.Code, envelope)
	}
}

// TestWatchEventsUDSDisconnectReleasesRead verifies cancellation reaches the
// actual HTTP service dependency and ends the single pending observation.
func TestWatchEventsUDSDisconnectReleasesRead(t *testing.T) {
	entered, ended := make(chan struct{}), make(chan struct{})
	service := &watchEventsService{fakeService: newFakeService(), watch: func(ctx context.Context, _ v1.RequestContext, _ v1.WatchEventsRequest) (v1.EventListResponse, error) {
		close(entered)
		<-ctx.Done()
		close(ended)
		return v1.EventListResponse{}, ctx.Err()
	}}
	_, client, _ := startTestServer(t, service, Config{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := client.WatchEvents(ctx, "", 1, 10000); result <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("watch never entered service")
	}
	cancel()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("watch retained disconnected request")
	}
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("client cancellation=%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watch client remained blocked")
	}
}
