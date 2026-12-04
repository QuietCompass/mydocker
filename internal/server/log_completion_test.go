package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	apiclient "mydocker/pkg/client"
)

// completionService adds an independently controlled evidence read without borrowing any lifecycle mutation method.
type completionService struct {
	*observationService
	read func(context.Context, v1.RequestContext, v1.GetLogCompletionRequest) (v1.LogCompletionResponse, error)
}

// GetLogCompletion delegates only to the fixture's observation hook, allowing cancellation and invalid evidence to be tested independently.
func (service *completionService) GetLogCompletion(ctx context.Context, correlation v1.RequestContext, input v1.GetLogCompletionRequest) (v1.LogCompletionResponse, error) {
	return service.read(ctx, correlation, input)
}

// newCompletionService advertises completion only when the corresponding service boundary is actually present.
func newCompletionService() *completionService {
	service := &completionService{observationService: newObservationService()}
	service.capabilities.Capabilities = append(service.capabilities.Capabilities, v1.Capability{Name: v1.CapabilityLogsCompletion, Revision: 1})
	service.read = func(_ context.Context, _ v1.RequestContext, input v1.GetLogCompletionRequest) (v1.LogCompletionResponse, error) {
		return v1.LogCompletionResponse{SchemaVersion: 1, ContainerID: input.ContainerID, AttemptID: input.AttemptID, State: v1.LogCompletionUnsealed}, nil
	}
	return service
}

// TestLogCompletionUsesPublicUDSClient binds selectors and correlation while keeping unsealed, sealed-empty and sealed nonempty observations distinct.
func TestLogCompletionUsesPublicUDSClient(t *testing.T) {
	cursor, err := v1.NewLogCursor("container?", "attempt?", 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, summary := range []*v1.LogCompletionSummary{nil, {}, {FinalCursor: cursor, StdoutSequence: 2, StderrSequence: 1, StdoutBytes: 9, StderrBytes: 5}} {
		service := newCompletionService()
		calls := 0
		expected := v1.LogCompletionResponse{SchemaVersion: 1, ContainerID: "container?", AttemptID: "attempt?", State: v1.LogCompletionUnsealed, Completion: summary}
		if summary != nil {
			expected.State = v1.LogCompletionComplete
		}
		service.read = func(_ context.Context, correlation v1.RequestContext, input v1.GetLogCompletionRequest) (v1.LogCompletionResponse, error) {
			calls++
			if correlation.OperationID != "" || correlation.RequestID == "" || input.ContainerID != "container?" || input.AttemptID != "attempt?" {
				t.Fatalf("bad observation request: %#v %#v", correlation, input)
			}
			return expected, nil
		}
		_, client, _ := startTestServer(t, service, Config{})
		capabilities, err := client.Capabilities(context.Background())
		if err != nil || len(capabilities.Capabilities) != 4 || capabilities.Capabilities[3] != (v1.Capability{Name: v1.CapabilityLogsCompletion, Revision: 1}) {
			t.Fatalf("discovery=%#v %v", capabilities, err)
		}
		response, err := client.GetLogCompletion(context.Background(), "container?", "attempt?")
		if err != nil || !reflect.DeepEqual(response, expected) || calls != 1 || service.createEffects != 0 {
			t.Fatalf("response=%#v error=%v calls=%d", response, err, calls)
		}
	}
}

// TestLogCompletionRejectsMalformedReadsBeforeService rejects path/owner/cursor injection, duplicate query selectors and mutation identities before evidence access.
func TestLogCompletionRejectsMalformedReadsBeforeService(t *testing.T) {
	service := newCompletionService()
	service.read = func(context.Context, v1.RequestContext, v1.GetLogCompletionRequest) (v1.LogCompletionResponse, error) {
		t.Fatal("invalid request reached completion reader")
		return v1.LogCompletionResponse{}, nil
	}
	for _, fixture := range []struct {
		method, path, body, operation string
		status                        int
	}{
		{"GET", "/v1/containers/container/logs/completion", "", "", 400},
		{"GET", "/v1/containers/container/logs/completion?attempt_id=", "", "", 400},
		{"GET", "/v1/containers/container/logs/completion?attempt_id=attempt%2Fother", "", "", 400},
		{"GET", "/v1/containers/container/logs/completion?attempt_id=attempt&attempt_id=attempt", "", "", 400},
		{"GET", "/v1/containers/container/logs/completion?Attempt_id=attempt", "", "", 400},
		{"GET", "/v1/containers/container/logs/completion?attempt_id=attempt&path=%2Ftmp%2Flog", "", "", 400},
		{"GET", "/v1/containers/container/logs/completion?attempt_id=attempt&owner=owner", "", "", 400},
		{"GET", "/v1/containers/container/logs/completion?attempt_id=attempt&cursor=1", "", "", 400},
		{"GET", "/v1/containers/container/logs/completion?attempt_id=attempt", "{}", "", 400},
		{"GET", "/v1/containers/container/logs/completion?attempt_id=attempt", "", "operation", 400},
		{"POST", "/v1/containers/container/logs/completion?attempt_id=attempt", "", "", 405},
		{"GET", "/v1/containers/nested/container/logs/completion?attempt_id=attempt", "", "", 404},
	} {
		t.Run(fixture.method+fixture.path+fixture.body+fixture.operation, func(t *testing.T) {
			request := httptest.NewRequest(fixture.method, fixture.path, strings.NewReader(fixture.body))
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

// TestCompletionUDSErrors verifies actual RemoteError transport without converting absent, stale or unreadable evidence into an unsealed success.
func TestCompletionUDSErrors(t *testing.T) {
	for _, code := range []v1.ErrorCode{v1.CodeNotFound, v1.CodeFailedPrecondition, v1.CodeUnavailable, v1.CodeInternal} {
		t.Run(string(code), func(t *testing.T) {
			service := newCompletionService()
			service.read = func(context.Context, v1.RequestContext, v1.GetLogCompletionRequest) (v1.LogCompletionResponse, error) {
				return v1.LogCompletionResponse{}, v1.WrapError(code, "attempt_id", "completion proof unavailable", false, errors.New("private owner/path evidence"))
			}
			_, client, _ := startTestServer(t, service, Config{})
			response, err := client.GetLogCompletion(context.Background(), "container", "attempt")
			var remote *apiclient.RemoteError
			if !errors.As(err, &remote) || remote.StatusCode != v1.HTTPStatus(code) || remote.Envelope.Error.Code != code || remote.Envelope.OperationID != "" || remote.Envelope.RequestID == "" || response.State != "" {
				t.Fatalf("response=%#v remote=%#v err=%v", response, remote, err)
			}
			if strings.Contains(err.Error(), "private owner/path evidence") || service.createEffects != 0 {
				t.Fatalf("read leaked private authority or mutated lifecycle: %v", err)
			}
		})
	}
}

// TestCompletionServerRejectsProof blocks wrong selectors and malformed counters even when a service tries to publish HTTP success.
func TestCompletionServerRejectsProof(t *testing.T) {
	for _, mutate := range []func(*v1.LogCompletionResponse){
		func(r *v1.LogCompletionResponse) { r.ContainerID = "other" },
		func(r *v1.LogCompletionResponse) { r.AttemptID = "other" },
		func(r *v1.LogCompletionResponse) { r.SchemaVersion = 2 },
		func(r *v1.LogCompletionResponse) { r.State = v1.LogCompletionComplete },
		func(r *v1.LogCompletionResponse) { r.Completion = &v1.LogCompletionSummary{} },
		func(r *v1.LogCompletionResponse) {
			r.State = v1.LogCompletionComplete
			r.Completion = &v1.LogCompletionSummary{StdoutBytes: 1}
		},
	} {
		service := newCompletionService()
		service.read = func(context.Context, v1.RequestContext, v1.GetLogCompletionRequest) (v1.LogCompletionResponse, error) {
			response := v1.LogCompletionResponse{SchemaVersion: 1, ContainerID: "container", AttemptID: "attempt", State: v1.LogCompletionUnsealed}
			mutate(&response)
			return response, nil
		}
		_, client, _ := startTestServer(t, service, Config{})
		_, err := client.GetLogCompletion(context.Background(), "container", "attempt")
		var remote *apiclient.RemoteError
		if !errors.As(err, &remote) || remote.StatusCode != 500 || remote.Envelope.Error.Code != v1.CodeInternal {
			t.Fatalf("accepted invalid service proof: %v", err)
		}
	}
}

// TestLogCompletionOptionalWiringPreservesExistingWire keeps old services usable and refuses capability claims when the new read dependency is absent.
func TestLogCompletionOptionalWiringPreservesExistingWire(t *testing.T) {
	legacy := newObservationService()
	_, client, socket := startTestServer(t, legacy, Config{})
	_, err := client.GetLogCompletion(context.Background(), "container", "attempt")
	var remote *apiclient.RemoteError
	if !errors.As(err, &remote) || remote.Envelope.Error.Code != v1.CodeUnavailable || remote.StatusCode != 503 {
		t.Fatalf("unwired completion=%v", err)
	}
	for _, service := range []*observationService{legacy, newCompletionService().observationService} {
		service.capabilities.Capabilities = []v1.Capability{{Name: v1.CapabilityLogsCompletion, Revision: 1}}
		request := httptest.NewRequest("GET", "/v1/capabilities", nil)
		request.Header.Set(v1.HeaderRequestID, "request")
		writer := httptest.NewRecorder()
		(&Server{service: service}).ServeHTTP(writer, request)
		if writer.Code != 500 {
			t.Fatalf("advertised unwired completion: %d %s", writer.Code, writer.Body)
		}
	}
	info, _ := json.Marshal(legacy.info)
	wait, _ := json.Marshal(serverWaitSnapshot())
	for _, fixture := range []struct{ path, expected string }{
		{"/v1/info", string(info) + "\n"},
		{"/v1/containers/container/logs?attempt_id=attempt&limit=1", "{\"frames\":[],\"has_more\":false}\n"},
		{"/v1/containers/container/wait?attempt_id=attempt&wait_ms=0", string(wait) + "\n"},
	} {
		response := sendReadRequest(t, socket, "GET", fixture.path, "", "")
		payload, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || response.StatusCode != 200 || string(payload) != fixture.expected {
			t.Fatalf("legacy %s status=%d wire=%s error=%v", fixture.path, response.StatusCode, payload, err)
		}
	}
}

// TestLogCompletionCancellationCannotPublishLateProof checks both pre-canceled requests and dependencies that finish after cancellation without relying on a timing threshold.
func TestLogCompletionCancellationCannotPublishLateProof(t *testing.T) {
	for _, before := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		service := newCompletionService()
		calls := 0
		service.read = func(context.Context, v1.RequestContext, v1.GetLogCompletionRequest) (v1.LogCompletionResponse, error) {
			calls++
			cancel()
			return v1.LogCompletionResponse{SchemaVersion: 1, ContainerID: "container", AttemptID: "attempt", State: v1.LogCompletionComplete, Completion: &v1.LogCompletionSummary{}}, nil
		}
		if before {
			cancel()
		}
		request := httptest.NewRequest("GET", "/v1/containers/container/logs/completion?attempt_id=attempt", nil).WithContext(ctx)
		request.Header.Set(v1.HeaderRequestID, "request")
		writer := httptest.NewRecorder()
		(&Server{service: service}).ServeHTTP(writer, request)
		cancel()
		var envelope v1.ErrorEnvelope
		if err := json.Unmarshal(writer.Body.Bytes(), &envelope); err != nil {
			t.Fatal(err)
		}
		if writer.Code != v1.HTTPStatus(v1.CodeCanceled) || envelope.Error.Code != v1.CodeCanceled || envelope.OperationID != "" || !envelope.Error.Retryable || (before && calls != 0) || (!before && calls != 1) {
			t.Fatalf("before=%v calls=%d status=%d envelope=%#v", before, calls, writer.Code, envelope)
		}
	}
}

// TestLogCompletionUDSDisconnectReleasesObservation proves real transport cancellation reaches only the read dependency and never starts a lifecycle operation.
func TestLogCompletionUDSDisconnectReleasesObservation(t *testing.T) {
	service := newCompletionService()
	entered, ended := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	service.read = func(ctx context.Context, _ v1.RequestContext, _ v1.GetLogCompletionRequest) (v1.LogCompletionResponse, error) {
		close(entered)
		<-ctx.Done()
		close(ended)
		return v1.LogCompletionResponse{}, ctx.Err()
	}
	_, client, _ := startTestServer(t, service, Config{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _, err := client.GetLogCompletion(ctx, "container", "attempt"); result <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("completion handler did not enter read dependency")
	}
	cancel()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("completion handler retained disconnected request")
	}
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("disconnected client=%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("disconnected client remained blocked")
	}
	if service.createEffects != 0 {
		t.Fatal("completion observation mutated lifecycle")
	}
}
