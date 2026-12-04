package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
	apiclient "mydocker/pkg/client"
)

// observationService embeds legacy routes and adds separately controllable discovery and wait boundaries.
type observationService struct {
	*fakeService
	capabilities v1.CapabilitiesResponse
	wait         func(context.Context, v1.RequestContext, v1.WaitContainerRequest) (v1.WaitContainerResponse, error)
}

// discoveryOnlyService models incomplete optional wiring that must not claim a usable wait boundary.
type discoveryOnlyService struct {
	*fakeService
	response v1.CapabilitiesResponse
}

// Capabilities supplies a claimed capability set while deliberately omitting the optional wait method.
func (service discoveryOnlyService) Capabilities(context.Context, v1.RequestContext, v1.GetCapabilitiesRequest) (v1.CapabilitiesResponse, error) {
	return service.response, nil
}

// TestCapabilitiesRouteRejectsUnavailableAdvertisedWait prevents an incomplete service from making Gateway infer that the advertised wait route works.
func TestCapabilitiesRouteRejectsUnavailableAdvertisedWait(t *testing.T) {
	for _, schema := range []uint32{1, 2} {
		service := discoveryOnlyService{fakeService: newFakeService(), response: v1.CapabilitiesResponse{SchemaVersion: schema, APIVersions: []string{"v1"}, Capabilities: []v1.Capability{{Name: "attempt.wait", Revision: 1}}}}
		request := httptest.NewRequest("GET", "/v1/capabilities", nil)
		request.Header.Set(v1.HeaderRequestID, "request")
		writer := httptest.NewRecorder()
		(&Server{service: service}).ServeHTTP(writer, request)
		if writer.Code != 500 {
			t.Fatalf("accepted unsupported discovery: %d %s", writer.Code, writer.Body)
		}
	}
}

// TestCapabilitiesRouteRejectsUnavailableEventWatch keeps discovery from
// advertising a watch route when only the original events paging API exists.
func TestCapabilitiesRouteRejectsUnavailableEventWatch(t *testing.T) {
	service := discoveryOnlyService{fakeService: newFakeService(), response: v1.CapabilitiesResponse{SchemaVersion: 1, APIVersions: []string{"v1"}, Capabilities: []v1.Capability{{Name: v1.CapabilityEventsWatch, Revision: 1}}}}
	_, api, _ := startTestServer(t, service, Config{})
	_, err := api.Capabilities(context.Background())
	var remote *apiclient.RemoteError
	if !errors.As(err, &remote) || remote.StatusCode != 500 || remote.Envelope.Error.Code != v1.CodeInternal {
		t.Fatalf("advertised unavailable watch boundary: %v", err)
	}
}

// TestCapabilitiesRejectMissingQuota refuses either quota claim unless both optional quota read methods are implemented.
func TestCapabilitiesRejectMissingQuota(t *testing.T) {
	for _, capabilities := range [][]v1.Capability{
		{{Name: v1.CapabilityQuotaLogsPage, Revision: 1}},
		{{Name: v1.CapabilityQuotaLogsCompletion, Revision: 1}},
		{{Name: v1.CapabilityQuotaLogsPage, Revision: 1}, {Name: v1.CapabilityQuotaLogsCompletion, Revision: 1}},
	} {
		service := discoveryOnlyService{fakeService: newFakeService(), response: v1.CapabilitiesResponse{SchemaVersion: 1, APIVersions: []string{"v1"}, Capabilities: capabilities}}
		_, api, _ := startTestServer(t, service, Config{})
		_, err := api.Capabilities(context.Background())
		var remote *apiclient.RemoteError
		if !errors.As(err, &remote) || remote.StatusCode != 500 || remote.Envelope.Error.Code != v1.CodeInternal || remote.Envelope.Error.Field != "capabilities" {
			t.Fatalf("accepted unavailable quota boundary %v: %v", capabilities, err)
		}
	}
}

// Capabilities returns the advertised fixture without adding fields to the embedded legacy Info response.
func (service *observationService) Capabilities(context.Context, v1.RequestContext, v1.GetCapabilitiesRequest) (v1.CapabilitiesResponse, error) {
	return service.capabilities, nil
}

// WaitContainer exposes a controlled observation hook; it never delegates to a legacy mutation method.
func (service *observationService) WaitContainer(ctx context.Context, correlation v1.RequestContext, input v1.WaitContainerRequest) (v1.WaitContainerResponse, error) {
	return service.wait(ctx, correlation, input)
}

// serverWaitSnapshot provides a minimal valid created Attempt for transport validation without invoking engine or kernel code.
func serverWaitSnapshot() v1.WaitContainerResponse {
	return v1.WaitContainerResponse{Container: v1.Container{ID: "container", SandboxID: "sandbox", AttemptID: "attempt", Spec: v1.ContainerSpec{RootFS: "rootfs", Process: v1.ProcessSpec{Argv: []string{"/bin/work"}}, Limits: v1.ResolvedResourceLimits{CPUUnlimited: true, MemoryUnlimited: true, PidsLimit: 1024}}, Status: v1.ContainerStatus{Phase: "created", Generation: 1, ObservedGeneration: 1, Outcome: v1.Outcome{Presence: "pending", OOM: "unknown"}}}}
}

// newObservationService advertises exactly the three implemented read contracts and supplies a read-only pending snapshot.
func newObservationService() *observationService {
	return &observationService{fakeService: newFakeService(), capabilities: v1.CapabilitiesResponse{SchemaVersion: 1, APIVersions: []string{"v1"}, Capabilities: []v1.Capability{{Name: "attempt.wait", Revision: 1}, {Name: "events.page", Revision: 1}, {Name: "logs.page", Revision: 1}}}, wait: func(context.Context, v1.RequestContext, v1.WaitContainerRequest) (v1.WaitContainerResponse, error) {
		return serverWaitSnapshot(), nil
	}}
}

// TestObservationEndpointsUsePublicUDSClient verifies both additive routes and exact selector/correlation transport through the real HTTP server.
func TestObservationEndpointsUsePublicUDSClient(t *testing.T) {
	service := newObservationService()
	calls := 0
	service.wait = func(_ context.Context, correlation v1.RequestContext, input v1.WaitContainerRequest) (v1.WaitContainerResponse, error) {
		calls++
		if correlation.OperationID != "" || correlation.RequestID == "" || input.ContainerID != "container" || input.AttemptID != "attempt" || input.WaitMilliseconds != 10000 {
			t.Fatalf("unexpected wait request: %#v %#v", correlation, input)
		}
		return serverWaitSnapshot(), nil
	}
	_, client, _ := startTestServer(t, service, Config{})
	capabilities, err := client.Capabilities(context.Background())
	if err != nil || len(capabilities.Capabilities) != 3 {
		t.Fatalf("capabilities=%#v %v", capabilities, err)
	}
	response, err := client.WaitContainer(context.Background(), "container", "attempt", 10000)
	if err != nil || response.Satisfied || calls != 1 {
		t.Fatalf("wait=%#v %v calls=%d", response, err, calls)
	}
}

// TestObservationRoutesRejectMalformedReadsBeforeService exercises query aliases, duplicate selectors, bodies, methods and forbidden mutation identities.
func TestObservationRoutesRejectMalformedReadsBeforeService(t *testing.T) {
	service := newObservationService()
	service.wait = func(context.Context, v1.RequestContext, v1.WaitContainerRequest) (v1.WaitContainerResponse, error) {
		t.Fatal("invalid request reached wait dependency")
		return v1.WaitContainerResponse{}, nil
	}
	for _, fixture := range []struct {
		method, path, body, operation string
		status                        int
	}{
		{"GET", "/v1/containers/container/wait?attempt_id=attempt", "", "", 400},
		{"GET", "/v1/containers/container/wait?wait_ms=0", "", "", 400},
		{"GET", "/v1/containers/container/wait?attempt_id=attempt&wait_ms=01", "", "", 400},
		{"GET", "/v1/containers/container/wait?attempt_id=attempt&wait_ms=%2B1", "", "", 400},
		{"GET", "/v1/containers/container/wait?attempt_id=attempt&wait_ms=-1", "", "", 400},
		{"GET", "/v1/containers/container/wait?attempt_id=attempt&wait_ms=10001", "", "", 400},
		{"GET", "/v1/containers/container/wait?attempt_id=attempt&wait_ms=1.0", "", "", 400},
		{"GET", "/v1/containers/container/wait?attempt_id=attempt&wait_ms=0&wait_ms=0", "", "", 400},
		{"GET", "/v1/containers/container/wait?attempt_id=attempt&attempt_id=other&wait_ms=0", "", "", 400},
		{"GET", "/v1/containers/container/wait?attempt_id=attempt&wait_ms=0&kill=true", "", "", 400},
		{"GET", "/v1/containers/container/wait?attempt_id=attempt&wait_ms=0", "{}", "", 400},
		{"GET", "/v1/containers/container/wait?attempt_id=attempt&wait_ms=0", "", "operation", 400},
		{"POST", "/v1/containers/container/wait?attempt_id=attempt&wait_ms=0", "", "", 405},
		{"GET", "/v1/containers/nested/container/wait?attempt_id=attempt&wait_ms=0", "", "", 404},
		{"GET", "/v1/capabilities?unsupported=1", "", "", 400},
		{"GET", "/v1/capabilities", "{}", "", 400},
		{"GET", "/v1/capabilities", "", "operation", 400},
		{"POST", "/v1/capabilities", "", "", 405},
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

// TestOptionalObservationRoutesPreserveLegacyWire returns explicit unavailability for old service implementations while their original endpoints remain byte-identical.
func TestOptionalObservationRoutesPreserveLegacyWire(t *testing.T) {
	service := newFakeService()
	_, _, socket := startTestServer(t, service, Config{})
	for _, fixture := range []struct {
		path   string
		status int
		wire   string
	}{
		{"/v1/capabilities", 503, ""}, {"/v1/containers/container/wait?attempt_id=attempt&wait_ms=0", 503, ""},
		{"/v1/info", 200, ""}, {"/v1/containers/container/logs?attempt_id=attempt&limit=1", 200, "{\"frames\":[],\"has_more\":false}\n"},
	} {
		response := sendReadRequest(t, socket, "GET", fixture.path, "", "")
		payload, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || response.StatusCode != fixture.status {
			t.Fatalf("%s: status=%d body=%s error=%v", fixture.path, response.StatusCode, payload, err)
		}
		if fixture.path == "/v1/info" {
			expected, _ := json.Marshal(service.info)
			fixture.wire = string(expected) + "\n"
		}
		if fixture.wire != "" && string(payload) != fixture.wire {
			t.Fatalf("legacy wire=%s want=%s", payload, fixture.wire)
		}
	}
}

// TestWaitRouteRejectsFalseTerminalAndWrongIdentity fails closed on malformed optional-service responses instead of publishing a successful observation.
func TestWaitRouteRejectsFalseTerminalAndWrongIdentity(t *testing.T) {
	for _, mutate := range []func(*v1.WaitContainerResponse){func(r *v1.WaitContainerResponse) { r.Satisfied = true }, func(r *v1.WaitContainerResponse) { r.Container.ID = "other" }, func(r *v1.WaitContainerResponse) { r.Container.AttemptID = "other" }} {
		service := newObservationService()
		service.wait = func(context.Context, v1.RequestContext, v1.WaitContainerRequest) (v1.WaitContainerResponse, error) {
			response := serverWaitSnapshot()
			mutate(&response)
			return response, nil
		}
		writer := httptest.NewRecorder()
		request := httptest.NewRequest("GET", "/v1/containers/container/wait?attempt_id=attempt&wait_ms=0", nil)
		request.Header.Set(v1.HeaderRequestID, "request")
		(&Server{service: service}).ServeHTTP(writer, request)
		if writer.Code != 500 {
			t.Fatalf("status=%d body=%s", writer.Code, writer.Body)
		}
	}
}

// TestWaitHandlerDeadlineRemainsAnObservationError verifies a shorter configured handler deadline does not masquerade as an ordinary pending snapshot.
func TestWaitHandlerDeadlineRemainsAnObservationError(t *testing.T) {
	service := newObservationService()
	service.wait = func(ctx context.Context, _ v1.RequestContext, _ v1.WaitContainerRequest) (v1.WaitContainerResponse, error) {
		<-ctx.Done()
		return v1.WaitContainerResponse{}, ctx.Err()
	}
	_, client, _ := startTestServer(t, service, Config{HandlerTimeout: 10 * time.Millisecond})
	_, err := client.WaitContainer(context.Background(), "container", "attempt", 10000)
	var remote *apiclient.RemoteError
	if !errors.As(err, &remote) || remote.Envelope.Error.Code != v1.CodeDeadlineExceeded {
		t.Fatalf("wait deadline=%v", err)
	}
}

// TestWaitUDSDisconnectCancelsOnlyTheServiceRead proves transport cancellation reaches the optional read dependency and releases the handler without touching lifecycle mutations.
func TestWaitUDSDisconnectCancelsOnlyTheServiceRead(t *testing.T) {
	service := newObservationService()
	entered := make(chan struct{})
	ended := make(chan struct{})
	result := make(chan error, 1)
	service.wait = func(ctx context.Context, _ v1.RequestContext, _ v1.WaitContainerRequest) (v1.WaitContainerResponse, error) {
		close(entered)
		<-ctx.Done()
		close(ended)
		return v1.WaitContainerResponse{}, ctx.Err()
	}
	_, client, _ := startTestServer(t, service, Config{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _, err := client.WaitContainer(ctx, "container", "attempt", 10000); result <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("wait handler did not start")
	}
	cancel()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("wait handler retained disconnected request")
	}
	select {
	case err := <-result:
		if err == nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled client=%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client remained blocked")
	}
	if service.createEffects != 0 {
		t.Fatal("observation changed lifecycle")
	}
}

// TestWaitCanceledEnvelopePreservesLegacyHTTPRetryAdvice pins the existing HTTP mapper's retryable cancellation without accepting a late successful snapshot or creating an operation identity.
func TestWaitCanceledEnvelopePreservesLegacyHTTPRetryAdvice(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	service := newObservationService()
	service.wait = func(context.Context, v1.RequestContext, v1.WaitContainerRequest) (v1.WaitContainerResponse, error) {
		cancel()
		return serverWaitSnapshot(), nil
	}
	request := httptest.NewRequest("GET", "/v1/containers/container/wait?attempt_id=attempt&wait_ms=0", nil).WithContext(ctx)
	request.Header.Set(v1.HeaderRequestID, "request")
	writer := httptest.NewRecorder()
	(&Server{service: service}).ServeHTTP(writer, request)
	var envelope v1.ErrorEnvelope
	if err := json.Unmarshal(writer.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if writer.Code != v1.HTTPStatus(v1.CodeCanceled) || envelope.Error.Code != v1.CodeCanceled || !envelope.Error.Retryable || envelope.OperationID != "" {
		t.Fatalf("canceled envelope=%#v status=%d", envelope, writer.Code)
	}
}
