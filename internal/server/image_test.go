package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
)

const transportManifestDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// imageServiceCall records the transport context and typed request delivered to one fake ImageService method.
type imageServiceCall struct {
	method         string
	requestContext v1.RequestContext
	importInput    v1.ImportImageRequest
	ensureInput    v1.EnsureImageRequest
	getInput       v1.GetImageRequest
	listInput      v1.ListImagesRequest
	removeInput    v1.RemoveImageRequest
}

// fakeImageService extends the lifecycle fake with injectable M4A responses and synchronized call evidence.
type fakeImageService struct {
	*fakeService

	mu         sync.Mutex
	calls      []imageServiceCall
	importHook func(v1.RequestContext, v1.ImportImageRequest) (v1.ImageResponse, error)
	ensureHook func(v1.RequestContext, v1.EnsureImageRequest) (v1.ImageResponse, error)
	getHook    func(v1.RequestContext, v1.GetImageRequest) (v1.ImageResponse, error)
	listHook   func(v1.RequestContext, v1.ListImagesRequest) (v1.ImageListResponse, error)
	removeHook func(v1.RequestContext, v1.RemoveImageRequest) (v1.OperationResponse, error)
}

// newFakeImageService constructs deterministic successful behavior for every M4A route.
func newFakeImageService() *fakeImageService {
	return &fakeImageService{fakeService: newFakeService()}
}

// record appends one immutable call snapshot for later transport-boundary assertions.
func (service *fakeImageService) record(call imageServiceCall) {
	service.mu.Lock()
	defer service.mu.Unlock()
	service.calls = append(service.calls, call)
}

// callSnapshot returns a race-safe copy of all ImageService calls observed so far.
func (service *fakeImageService) callSnapshot() []imageServiceCall {
	service.mu.Lock()
	defer service.mu.Unlock()
	return append([]imageServiceCall(nil), service.calls...)
}

// ImportImage records strict request decoding and returns either an injected or canonical import result.
func (service *fakeImageService) ImportImage(_ context.Context, requestContext v1.RequestContext, input v1.ImportImageRequest) (v1.ImageResponse, error) {
	service.record(imageServiceCall{method: "import", requestContext: requestContext, importInput: input})
	if service.importHook != nil {
		return service.importHook(requestContext, input)
	}
	image := newTransportImage(transportManifestDigest, input.Reference)
	operation := newTransportOperation(requestContext.OperationID, "import", image.Digest)
	return v1.ImageResponse{Image: image, Operation: &operation}, nil
}

// EnsureImage records the path-decoded digest and returns one complete local Image projection.
func (service *fakeImageService) EnsureImage(_ context.Context, requestContext v1.RequestContext, input v1.EnsureImageRequest) (v1.ImageResponse, error) {
	service.record(imageServiceCall{method: "ensure", requestContext: requestContext, ensureInput: input})
	if service.ensureHook != nil {
		return service.ensureHook(requestContext, input)
	}
	inventory := newTransportImageInventory()
	return v1.ImageResponse{Image: newTransportImage(input.Digest), Inventory: &inventory}, nil
}

// GetImage records the digest or reference selector and returns an Image that satisfies it.
func (service *fakeImageService) GetImage(_ context.Context, requestContext v1.RequestContext, input v1.GetImageRequest) (v1.ImageResponse, error) {
	service.record(imageServiceCall{method: "get", requestContext: requestContext, getInput: input})
	if service.getHook != nil {
		return service.getHook(requestContext, input)
	}
	digest := input.Digest
	if digest == "" {
		digest = transportManifestDigest
	}
	return v1.ImageResponse{Image: newTransportImage(digest, input.Reference)}, nil
}

// ListImages records the decoded exclusive cursor and bound and returns an empty deterministic page.
func (service *fakeImageService) ListImages(_ context.Context, requestContext v1.RequestContext, input v1.ListImagesRequest) (v1.ImageListResponse, error) {
	service.record(imageServiceCall{method: "list", requestContext: requestContext, listInput: input})
	if service.listHook != nil {
		return service.listHook(requestContext, input)
	}
	return v1.ImageListResponse{Images: []v1.Image{}}, nil
}

// RemoveImage records the exact selector and returns a terminal delete operation for its resolved digest.
func (service *fakeImageService) RemoveImage(_ context.Context, requestContext v1.RequestContext, input v1.RemoveImageRequest) (v1.OperationResponse, error) {
	service.record(imageServiceCall{method: "remove", requestContext: requestContext, removeInput: input})
	if service.removeHook != nil {
		return service.removeHook(requestContext, input)
	}
	target := input.Digest
	if target == "" {
		target = transportManifestDigest
	}
	return v1.OperationResponse{Operation: newTransportOperation(requestContext.OperationID, "delete", target)}, nil
}

// newTransportImage builds one schema-valid available Image for UDS response validation tests.
func newTransportImage(digest string, references ...string) v1.Image {
	filtered := make([]string, 0, len(references))
	for _, reference := range references {
		if reference != "" {
			filtered = append(filtered, reference)
		}
	}
	return v1.Image{
		Digest: digest,
		Manifest: v1.ImageDescriptor{
			MediaType: "application/vnd.oci.image.manifest.v1+json",
			Digest:    digest,
			Size:      123,
		},
		Config: v1.ImageDescriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			Size:      45,
		},
		Layers: []v1.ImageDescriptor{{
			MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
			Digest:    "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
			Size:      67,
		}},
		DiffIDs:      []string{"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"},
		ChainID:      "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
		References:   filtered,
		OS:           "linux",
		Architecture: "amd64",
		Availability: "available",
		CreatedAt:    time.Unix(1, 0).UTC(),
	}
}

// newTransportImageInventory returns one bounded path-free observation used by
// successful EnsureImage transport fixtures.
func newTransportImageInventory() v1.ImageInventory {
	return v1.ImageInventory{
		ContentLogicalBytes: 235, ContentUniqueBytes: 235,
		UnpackedApparentBytes: 64, UnpackedAllocatedBytes: 4096, UnpackedInodes: 2,
	}
}

// newTransportOperation builds a terminal schema-valid mutation result bound to one Image digest.
func newTransportOperation(operationID, operationType, targetDigest string) v1.Operation {
	return v1.Operation{
		ID:     operationID,
		Type:   operationType,
		Target: v1.ResourceRef{Kind: "image", ID: targetDigest},
		Fingerprint: v1.RequestFingerprint{
			Version: 1,
			SHA256:  strings.Repeat("f", 64),
		},
		State: "succeeded", Stage: "complete", Result: "succeeded", Reason: "none",
	}
}

// sendImageRequest sends caller-controlled method, path, bytes, and correlation headers over the temporary UDS.
func sendImageRequest(t *testing.T, socketPath, method, path, body, requestID, operationID string) *http.Response {
	t.Helper()
	var payload *strings.Reader
	if body == "" {
		payload = strings.NewReader("")
	} else {
		payload = strings.NewReader(body)
	}
	request, err := http.NewRequest(method, "http://mydocker"+path, payload)
	if err != nil {
		t.Fatalf("new image request: %v", err)
	}
	if body != "" {
		request.Header.Set("Content-Type", v1.MediaTypeJSON)
	}
	if requestID != "" {
		request.Header.Set(v1.HeaderRequestID, requestID)
	}
	if operationID != "" {
		request.Header.Set(v1.HeaderOperationID, operationID)
	}
	response, err := rawUnixHTTPClient(socketPath).Do(request)
	if err != nil {
		t.Fatalf("send image request: %v", err)
	}
	return response
}

// requireImageAPIError decodes one strict error envelope and checks its stable HTTP and API classification.
func requireImageAPIError(t *testing.T, response *http.Response, status int, code v1.ErrorCode, field string) v1.ErrorEnvelope {
	t.Helper()
	defer response.Body.Close()
	var envelope v1.ErrorEnvelope
	if err := json.NewDecoder(response.Body).Decode(&envelope); err != nil {
		t.Fatalf("decode image error: %v", err)
	}
	if response.StatusCode != status || envelope.Error.Code != code || envelope.Error.Field != field {
		t.Fatalf("status/error = %d/%#v, want %d %q field %q", response.StatusCode, envelope.Error, status, code, field)
	}
	return envelope
}

// escapedTransportDigest returns the canonical digest with its action separator escaped as one path segment.
func escapedTransportDigest(digest string) string {
	return strings.Replace(digest, ":", "%3A", 1)
}

// TestImageRoutesDispatchCanonicalInputs verifies all five M4A operations preserve decoded selectors and request identities over UDS.
func TestImageRoutesDispatchCanonicalInputs(t *testing.T) {
	service := newFakeImageService()
	_, _, socketPath := startTestServer(t, service, Config{})
	reference := "registry.example/ns/image:tag+build"
	escapedDigest := escapedTransportDigest(transportManifestDigest)
	tests := []struct {
		name        string
		method      string
		path        string
		body        string
		operationID string
		status      int
		wantMethod  string
	}{
		{
			name: "import", method: http.MethodPost, path: v1.BasePath + "/images:import",
			body:        `{"layout_id":"layout-one","manifest_digest":"` + transportManifestDigest + `","reference":"` + reference + `"}`,
			operationID: "operation-import", status: http.StatusCreated, wantMethod: "import",
		},
		{name: "ensure digest", method: http.MethodGet, path: v1.BasePath + "/images/" + escapedDigest + ":ensure", status: http.StatusOK, wantMethod: "ensure"},
		{name: "get digest", method: http.MethodGet, path: v1.BasePath + "/images/" + escapedDigest, status: http.StatusOK, wantMethod: "get"},
		{name: "get reference", method: http.MethodGet, path: v1.BasePath + "/images:resolve?reference=" + url.QueryEscape(reference), status: http.StatusOK, wantMethod: "get"},
		{name: "list", method: http.MethodGet, path: v1.BasePath + "/images", status: http.StatusOK, wantMethod: "list"},
		{name: "remove digest", method: http.MethodDelete, path: v1.BasePath + "/images/" + escapedDigest, body: `{}`, operationID: "operation-remove-digest", status: http.StatusOK, wantMethod: "remove"},
		{name: "remove reference", method: http.MethodDelete, path: v1.BasePath + "/images:resolve?reference=" + url.QueryEscape(reference), body: `{}`, operationID: "operation-remove-reference", status: http.StatusOK, wantMethod: "remove"},
	}
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			requestID := fmt.Sprintf("request-image-%d", index)
			response := sendImageRequest(t, socketPath, test.method, test.path, test.body, requestID, test.operationID)
			defer response.Body.Close()
			if response.StatusCode != test.status {
				var envelope v1.ErrorEnvelope
				_ = json.NewDecoder(response.Body).Decode(&envelope)
				t.Fatalf("status/error = %d/%#v, want %d", response.StatusCode, envelope.Error, test.status)
			}
			if response.Header.Get(v1.HeaderRequestID) != requestID || response.Header.Get(v1.HeaderOperationID) != test.operationID {
				t.Fatalf("correlation headers = %q/%q", response.Header.Get(v1.HeaderRequestID), response.Header.Get(v1.HeaderOperationID))
			}
			calls := service.callSnapshot()
			call := calls[len(calls)-1]
			if call.method != test.wantMethod || call.requestContext != (v1.RequestContext{RequestID: requestID, OperationID: test.operationID}) {
				t.Fatalf("service call = %#v", call)
			}
			switch test.name {
			case "import":
				if call.importInput.LayoutID != "layout-one" || call.importInput.ManifestDigest != transportManifestDigest || call.importInput.Reference != reference {
					t.Fatalf("import input = %#v", call.importInput)
				}
			case "ensure digest":
				if call.ensureInput.Digest != transportManifestDigest {
					t.Fatalf("ensure input = %#v", call.ensureInput)
				}
			case "get digest":
				if call.getInput != (v1.GetImageRequest{Digest: transportManifestDigest}) {
					t.Fatalf("get digest input = %#v", call.getInput)
				}
			case "get reference":
				if call.getInput != (v1.GetImageRequest{Reference: reference}) {
					t.Fatalf("get reference input = %#v", call.getInput)
				}
			case "list":
				if call.listInput != (v1.ListImagesRequest{Limit: defaultImagePageLimit}) {
					t.Fatalf("list input = %#v", call.listInput)
				}
			case "remove digest":
				if call.removeInput != (v1.RemoveImageRequest{Digest: transportManifestDigest}) {
					t.Fatalf("remove digest input = %#v", call.removeInput)
				}
			case "remove reference":
				if call.removeInput != (v1.RemoveImageRequest{Reference: reference}) {
					t.Fatalf("remove reference input = %#v", call.removeInput)
				}
			}
		})
	}
}

// TestImageAbsentReferenceNoop verifies the transport keeps an already-missing
// mutable selector explicit in the operation result.
func TestImageAbsentReferenceNoop(t *testing.T) {
	service := newFakeImageService()
	reference := "registry.example/demo:missing"
	service.removeHook = func(requestContext v1.RequestContext, input v1.RemoveImageRequest) (v1.OperationResponse, error) {
		if input != (v1.RemoveImageRequest{Reference: reference}) {
			t.Fatalf("RemoveImage input = %#v", input)
		}
		value := newTransportOperation(requestContext.OperationID, "delete", transportManifestDigest)
		value.Target = v1.ResourceRef{Kind: "image_reference", ID: reference}
		value.Result = "noop"
		return v1.OperationResponse{Operation: value}, nil
	}
	_, _, socketPath := startTestServer(t, service, Config{})
	response := sendImageRequest(t, socketPath, http.MethodDelete,
		v1.BasePath+"/images:resolve?reference="+url.QueryEscape(reference), `{}`,
		"request-remove-missing-reference", "operation-remove-missing-reference")
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		var envelope v1.ErrorEnvelope
		_ = json.NewDecoder(response.Body).Decode(&envelope)
		t.Fatalf("status/error = %d/%#v, want 200", response.StatusCode, envelope.Error)
	}
	var result v1.OperationResponse
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatalf("decode missing-reference result: %v", err)
	}
	if result.Operation.Target != (v1.ResourceRef{Kind: "image_reference", ID: reference}) || result.Operation.Result != "noop" {
		t.Fatalf("missing-reference result = %#v", result)
	}
}

// TestImageRouteMethodsAreClosed verifies each route advertises only its explicit method vocabulary without service dispatch.
func TestImageRouteMethodsAreClosed(t *testing.T) {
	service := newFakeImageService()
	_, _, socketPath := startTestServer(t, service, Config{})
	escapedDigest := escapedTransportDigest(transportManifestDigest)
	tests := []struct {
		name   string
		method string
		path   string
		body   string
		allow  string
	}{
		{name: "import", method: http.MethodGet, path: v1.BasePath + "/images:import", allow: http.MethodPost},
		{name: "ensure", method: http.MethodPost, path: v1.BasePath + "/images/" + escapedDigest + ":ensure", body: `{}`, allow: http.MethodGet},
		{name: "list", method: http.MethodPost, path: v1.BasePath + "/images", body: `{}`, allow: http.MethodGet},
		{name: "digest", method: http.MethodPut, path: v1.BasePath + "/images/" + escapedDigest, body: `{}`, allow: "GET, DELETE"},
		{name: "reference", method: http.MethodPost, path: v1.BasePath + "/images:resolve?reference=repo%2Fimage%3Atag", body: `{}`, allow: "GET, DELETE"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := sendImageRequest(t, socketPath, test.method, test.path, test.body, "request-method", "")
			requireImageAPIError(t, response, http.StatusMethodNotAllowed, v1.CodeMethodNotAllowed, "method")
			if response.Header.Get("Allow") != test.allow {
				t.Fatalf("Allow = %q, want %q", response.Header.Get("Allow"), test.allow)
			}
		})
	}
	if calls := service.callSnapshot(); len(calls) != 0 {
		t.Fatalf("unsupported methods reached service: %#v", calls)
	}
}

// TestImageRoutesRejectBodiesAndAmbiguousQueries verifies read bodies, mutation JSON, and selectors stay canonical.
func TestImageRoutesRejectBodiesAndAmbiguousQueries(t *testing.T) {
	service := newFakeImageService()
	_, _, socketPath := startTestServer(t, service, Config{})
	escapedDigest := escapedTransportDigest(transportManifestDigest)
	tests := []struct {
		name        string
		method      string
		path        string
		body        string
		operationID string
		field       string
	}{
		{name: "import unknown field", method: http.MethodPost, path: v1.BasePath + "/images:import", body: `{"layout_id":"layout-one","future":true}`, operationID: "operation-body", field: "body"},
		{name: "import unknown query", method: http.MethodPost, path: v1.BasePath + "/images:import?future=true", body: `{"layout_id":"layout-one"}`, operationID: "operation-query", field: "query.future"},
		{name: "ensure body", method: http.MethodGet, path: v1.BasePath + "/images/" + escapedDigest + ":ensure", body: `{}`, field: "body"},
		{name: "ensure query", method: http.MethodGet, path: v1.BasePath + "/images/" + escapedDigest + ":ensure?future=true", field: "query.future"},
		{name: "digest get body", method: http.MethodGet, path: v1.BasePath + "/images/" + escapedDigest, body: `{}`, field: "body"},
		{name: "digest query", method: http.MethodGet, path: v1.BasePath + "/images/" + escapedDigest + "?future=true", field: "query.future"},
		{name: "reference body", method: http.MethodGet, path: v1.BasePath + "/images:resolve?reference=repo%2Fimage%3Atag", body: `{}`, field: "body"},
		{name: "reference missing", method: http.MethodGet, path: v1.BasePath + "/images:resolve", field: "reference"},
		{name: "reference duplicate", method: http.MethodGet, path: v1.BasePath + "/images:resolve?reference=one&reference=two", field: "query.reference"},
		{name: "reference unknown query", method: http.MethodGet, path: v1.BasePath + "/images:resolve?reference=repo%3Atag&future=true", field: "query.future"},
		{name: "list body", method: http.MethodGet, path: v1.BasePath + "/images", body: `{}`, field: "body"},
		{name: "list duplicate", method: http.MethodGet, path: v1.BasePath + "/images?limit=1&limit=2", field: "query.limit"},
		{name: "digest delete requires object", method: http.MethodDelete, path: v1.BasePath + "/images/" + escapedDigest, operationID: "operation-empty", field: "content_type"},
		{name: "digest delete rejects fields", method: http.MethodDelete, path: v1.BasePath + "/images/" + escapedDigest, body: `{"force":true}`, operationID: "operation-delete", field: "body"},
		{name: "reference delete rejects fields", method: http.MethodDelete, path: v1.BasePath + "/images:resolve?reference=repo%3Atag", body: `{"force":true}`, operationID: "operation-delete-ref", field: "body"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := sendImageRequest(t, socketPath, test.method, test.path, test.body, "request-canonical", test.operationID)
			requireImageAPIError(t, response, http.StatusBadRequest, v1.CodeInvalidArgument, test.field)
		})
	}
	if calls := service.callSnapshot(); len(calls) != 0 {
		t.Fatalf("non-canonical requests reached service: %#v", calls)
	}
}

// TestImageRequestHeadersEnforceMutationAndReadIdentity verifies exact request and operation header cardinality.
func TestImageRequestHeadersEnforceMutationAndReadIdentity(t *testing.T) {
	service := newFakeImageService()
	_, _, socketPath := startTestServer(t, service, Config{})
	tests := []struct {
		name        string
		method      string
		path        string
		body        string
		requestID   string
		operationID string
		field       string
	}{
		{name: "import missing request", method: http.MethodPost, path: v1.BasePath + "/images:import", body: `{"layout_id":"layout-one"}`, operationID: "operation-import", field: "request_id"},
		{name: "import missing operation", method: http.MethodPost, path: v1.BasePath + "/images:import", body: `{"layout_id":"layout-one"}`, requestID: "request-import", field: "operation_id"},
		{name: "read rejects operation", method: http.MethodGet, path: v1.BasePath + "/images", requestID: "request-list", operationID: "operation-read", field: "operation_id"},
		{name: "delete missing operation", method: http.MethodDelete, path: v1.BasePath + "/images:resolve?reference=repo%3Atag", body: `{}`, requestID: "request-delete", field: "operation_id"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := sendImageRequest(t, socketPath, test.method, test.path, test.body, test.requestID, test.operationID)
			envelope := requireImageAPIError(t, response, http.StatusBadRequest, v1.CodeInvalidArgument, test.field)
			if envelope.RequestID != test.requestID || envelope.OperationID != test.operationID {
				t.Fatalf("error correlation = %q/%q", envelope.RequestID, envelope.OperationID)
			}
		})
	}
	if calls := service.callSnapshot(); len(calls) != 0 {
		t.Fatalf("invalid header requests reached service: %#v", calls)
	}
}

// TestImageHeadersRejectDuplicateValues verifies proxies cannot create ambiguous correlation identities.
func TestImageHeadersRejectDuplicateValues(t *testing.T) {
	service := newFakeImageService()
	_, _, socketPath := startTestServer(t, service, Config{})
	tests := []struct {
		name      string
		duplicate string
		field     string
	}{
		{name: "request", duplicate: v1.HeaderRequestID, field: "request_id"},
		{name: "operation", duplicate: v1.HeaderOperationID, field: "operation_id"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodPost, "http://mydocker"+v1.BasePath+"/images:import", strings.NewReader(`{"layout_id":"layout-one"}`))
			if err != nil {
				t.Fatalf("new duplicate-header request: %v", err)
			}
			request.Header.Set("Content-Type", v1.MediaTypeJSON)
			request.Header.Set(v1.HeaderRequestID, "request-one")
			request.Header.Set(v1.HeaderOperationID, "operation-one")
			request.Header.Add(test.duplicate, "duplicate-two")
			response, err := rawUnixHTTPClient(socketPath).Do(request)
			if err != nil {
				t.Fatalf("send duplicate-header request: %v", err)
			}
			requireImageAPIError(t, response, http.StatusBadRequest, v1.CodeInvalidArgument, test.field)
		})
	}
	if calls := service.callSnapshot(); len(calls) != 0 {
		t.Fatalf("duplicate headers reached service: %#v", calls)
	}
}

// TestImageDigestAndReferenceEscapingRejectsAmbiguity verifies encoded selectors remain one canonical resource identity.
func TestImageDigestAndReferenceEscapingRejectsAmbiguity(t *testing.T) {
	service := newFakeImageService()
	_, _, socketPath := startTestServer(t, service, Config{})
	tests := []struct {
		name  string
		path  string
		field string
	}{
		{name: "encoded slash in digest", path: v1.BasePath + "/images/sha256%2F" + strings.Repeat("a", 64), field: "digest"},
		{name: "double-escaped digest separator", path: v1.BasePath + "/images/sha256%253A" + strings.Repeat("a", 64), field: "digest"},
		{name: "literal plus becomes reference space", path: v1.BasePath + "/images:resolve?reference=repo/image:tag+build", field: "reference"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := sendImageRequest(t, socketPath, http.MethodGet, test.path, "", "request-escape", "")
			requireImageAPIError(t, response, http.StatusBadRequest, v1.CodeInvalidArgument, test.field)
		})
	}
	if calls := service.callSnapshot(); len(calls) != 0 {
		t.Fatalf("ambiguous selectors reached service: %#v", calls)
	}
}

// TestImageListPaginationBounds verifies the default, minimum, maximum, and exclusive digest cursor passed to the service.
func TestImageListPaginationBounds(t *testing.T) {
	service := newFakeImageService()
	_, _, socketPath := startTestServer(t, service, Config{})
	tests := []struct {
		name string
		path string
		want v1.ListImagesRequest
	}{
		{name: "default", path: v1.BasePath + "/images", want: v1.ListImagesRequest{Limit: 50}},
		{name: "minimum", path: v1.BasePath + "/images?limit=1", want: v1.ListImagesRequest{Limit: 1}},
		{name: "maximum", path: v1.BasePath + "/images?limit=100", want: v1.ListImagesRequest{Limit: 100}},
		{name: "cursor", path: v1.BasePath + "/images?after=" + url.QueryEscape(transportManifestDigest) + "&limit=7", want: v1.ListImagesRequest{AfterDigest: transportManifestDigest, Limit: 7}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			before := len(service.callSnapshot())
			response := sendImageRequest(t, socketPath, http.MethodGet, test.path, "", "request-page", "")
			defer response.Body.Close()
			if response.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", response.StatusCode)
			}
			calls := service.callSnapshot()
			if len(calls) != before+1 || calls[len(calls)-1].listInput != test.want {
				t.Fatalf("list calls = %#v, want %#v", calls, test.want)
			}
		})
	}
}

// TestImageListPaginationRejectsOutOfBounds verifies malformed limits and cursors fail before service dispatch.
func TestImageListPaginationRejectsOutOfBounds(t *testing.T) {
	service := newFakeImageService()
	_, _, socketPath := startTestServer(t, service, Config{})
	tests := []struct {
		name  string
		path  string
		field string
	}{
		{name: "zero", path: v1.BasePath + "/images?limit=0", field: "limit"},
		{name: "negative", path: v1.BasePath + "/images?limit=-1", field: "limit"},
		{name: "over maximum", path: v1.BasePath + "/images?limit=101", field: "limit"},
		{name: "not decimal", path: v1.BasePath + "/images?limit=ten", field: "limit"},
		{name: "bad cursor", path: v1.BasePath + "/images?after=sha256%3AABC", field: "after"},
		{name: "unknown", path: v1.BasePath + "/images?sort=created", field: "query.sort"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := sendImageRequest(t, socketPath, http.MethodGet, test.path, "", "request-bad-page", "")
			requireImageAPIError(t, response, http.StatusBadRequest, v1.CodeInvalidArgument, test.field)
		})
	}
	if calls := service.callSnapshot(); len(calls) != 0 {
		t.Fatalf("invalid pages reached service: %#v", calls)
	}
}

// TestImageRoutesFailClosedWithoutImageService verifies all five operation classes report explicit unavailable wiring.
func TestImageRoutesFailClosedWithoutImageService(t *testing.T) {
	_, _, socketPath := startTestServer(t, newFakeService(), Config{})
	escapedDigest := escapedTransportDigest(transportManifestDigest)
	tests := []struct {
		name        string
		method      string
		path        string
		body        string
		operationID string
	}{
		{name: "import", method: http.MethodPost, path: v1.BasePath + "/images:import", body: `{"layout_id":"layout-one"}`, operationID: "operation-import"},
		{name: "ensure", method: http.MethodGet, path: v1.BasePath + "/images/" + escapedDigest + ":ensure"},
		{name: "get digest", method: http.MethodGet, path: v1.BasePath + "/images/" + escapedDigest},
		{name: "get reference", method: http.MethodGet, path: v1.BasePath + "/images:resolve?reference=repo%3Atag"},
		{name: "list", method: http.MethodGet, path: v1.BasePath + "/images"},
		{name: "remove digest", method: http.MethodDelete, path: v1.BasePath + "/images/" + escapedDigest, body: `{}`, operationID: "operation-remove"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := sendImageRequest(t, socketPath, test.method, test.path, test.body, "request-unavailable", test.operationID)
			envelope := requireImageAPIError(t, response, http.StatusServiceUnavailable, v1.CodeUnavailable, "images")
			if envelope.RequestID != "request-unavailable" || envelope.OperationID != test.operationID {
				t.Fatalf("unavailable correlation = %q/%q", envelope.RequestID, envelope.OperationID)
			}
		})
	}
}

// TestImageRoutesRejectInvalidServiceResponses verifies every M4A response path fails closed on malformed projections.
func TestImageRoutesRejectInvalidServiceResponses(t *testing.T) {
	escapedDigest := escapedTransportDigest(transportManifestDigest)
	service := newFakeImageService()
	_, _, socketPath := startTestServer(t, service, Config{})
	tests := []struct {
		name        string
		method      string
		path        string
		body        string
		operationID string
		configure   func(*fakeImageService)
		field       string
	}{
		{
			name: "import", method: http.MethodPost, path: v1.BasePath + "/images:import", body: `{"layout_id":"layout-one"}`,
			operationID: "operation-invalid-import", field: "image",
			configure: func(service *fakeImageService) {
				service.importHook = func(v1.RequestContext, v1.ImportImageRequest) (v1.ImageResponse, error) {
					return v1.ImageResponse{}, nil
				}
			},
		},
		{
			name: "ensure", method: http.MethodGet, path: v1.BasePath + "/images/" + escapedDigest + ":ensure", field: "image",
			configure: func(service *fakeImageService) {
				service.ensureHook = func(v1.RequestContext, v1.EnsureImageRequest) (v1.ImageResponse, error) {
					return v1.ImageResponse{}, nil
				}
			},
		},
		{
			name: "get digest", method: http.MethodGet, path: v1.BasePath + "/images/" + escapedDigest, field: "image",
			configure: func(service *fakeImageService) {
				service.getHook = func(v1.RequestContext, v1.GetImageRequest) (v1.ImageResponse, error) { return v1.ImageResponse{}, nil }
			},
		},
		{
			name: "get reference", method: http.MethodGet, path: v1.BasePath + "/images:resolve?reference=repo%3Atag", field: "image",
			configure: func(service *fakeImageService) {
				service.getHook = func(v1.RequestContext, v1.GetImageRequest) (v1.ImageResponse, error) { return v1.ImageResponse{}, nil }
			},
		},
		{
			name: "list", method: http.MethodGet, path: v1.BasePath + "/images", field: "images",
			configure: func(service *fakeImageService) {
				service.listHook = func(v1.RequestContext, v1.ListImagesRequest) (v1.ImageListResponse, error) {
					return v1.ImageListResponse{Images: []v1.Image{newTransportImage(transportManifestDigest)}, NextAfterDigest: ""}, nil
				}
			},
		},
		{
			name: "remove", method: http.MethodDelete, path: v1.BasePath + "/images/" + escapedDigest, body: `{}`,
			operationID: "operation-invalid-remove", field: "operation",
			configure: func(service *fakeImageService) {
				service.removeHook = func(v1.RequestContext, v1.RemoveImageRequest) (v1.OperationResponse, error) {
					return v1.OperationResponse{}, nil
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service.importHook = nil
			service.ensureHook = nil
			service.getHook = nil
			service.listHook = nil
			service.removeHook = nil
			test.configure(service)
			response := sendImageRequest(t, socketPath, test.method, test.path, test.body, "request-invalid-response", test.operationID)
			envelope := requireImageAPIError(t, response, http.StatusInternalServerError, v1.CodeInternal, test.field)
			if envelope.OperationID != test.operationID || response.Header.Get(v1.HeaderOperationID) != test.operationID {
				t.Fatalf("invalid-response operation correlation = %q/%q", envelope.OperationID, response.Header.Get(v1.HeaderOperationID))
			}
		})
	}
}

// TestImageMutationsRejectMismatchedOperationIdentity verifies service output cannot replace the caller's durable retry identity.
func TestImageMutationsRejectMismatchedOperationIdentity(t *testing.T) {
	escapedDigest := escapedTransportDigest(transportManifestDigest)
	service := newFakeImageService()
	_, _, socketPath := startTestServer(t, service, Config{})
	tests := []struct {
		name      string
		method    string
		path      string
		body      string
		configure func(*fakeImageService)
	}{
		{
			name: "import omits operation", method: http.MethodPost, path: v1.BasePath + "/images:import", body: `{"layout_id":"layout-one"}`,
			configure: func(service *fakeImageService) {
				service.importHook = func(v1.RequestContext, v1.ImportImageRequest) (v1.ImageResponse, error) {
					return v1.ImageResponse{Image: newTransportImage(transportManifestDigest)}, nil
				}
			},
		},
		{
			name: "import", method: http.MethodPost, path: v1.BasePath + "/images:import", body: `{"layout_id":"layout-one"}`,
			configure: func(service *fakeImageService) {
				service.importHook = func(v1.RequestContext, v1.ImportImageRequest) (v1.ImageResponse, error) {
					image := newTransportImage(transportManifestDigest)
					operation := newTransportOperation("operation-other", "import", image.Digest)
					return v1.ImageResponse{Image: image, Operation: &operation}, nil
				}
			},
		},
		{
			name: "remove", method: http.MethodDelete, path: v1.BasePath + "/images/" + escapedDigest, body: `{}`,
			configure: func(service *fakeImageService) {
				service.removeHook = func(v1.RequestContext, v1.RemoveImageRequest) (v1.OperationResponse, error) {
					return v1.OperationResponse{Operation: newTransportOperation("operation-other", "delete", transportManifestDigest)}, nil
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service.importHook = nil
			service.removeHook = nil
			test.configure(service)
			response := sendImageRequest(t, socketPath, test.method, test.path, test.body, "request-operation-match", "operation-requested")
			requireImageAPIError(t, response, http.StatusInternalServerError, v1.CodeInternal, "operation")
		})
	}
}

// TestImageReadsRejectMutationMetadata verifies read-only Image endpoints never emit an operation body that contradicts their headers.
func TestImageReadsRejectMutationMetadata(t *testing.T) {
	escapedDigest := escapedTransportDigest(transportManifestDigest)
	service := newFakeImageService()
	_, _, socketPath := startTestServer(t, service, Config{})
	tests := []struct {
		name      string
		path      string
		configure func(*fakeImageService)
	}{
		{
			name: "ensure", path: v1.BasePath + "/images/" + escapedDigest + ":ensure",
			configure: func(service *fakeImageService) {
				service.ensureHook = func(v1.RequestContext, v1.EnsureImageRequest) (v1.ImageResponse, error) {
					image := newTransportImage(transportManifestDigest)
					operation := newTransportOperation("operation-in-read", "import", image.Digest)
					return v1.ImageResponse{Image: image, Operation: &operation}, nil
				}
			},
		},
		{
			name: "get digest", path: v1.BasePath + "/images/" + escapedDigest,
			configure: func(service *fakeImageService) {
				service.getHook = func(v1.RequestContext, v1.GetImageRequest) (v1.ImageResponse, error) {
					image := newTransportImage(transportManifestDigest)
					operation := newTransportOperation("operation-in-read", "import", image.Digest)
					return v1.ImageResponse{Image: image, Operation: &operation}, nil
				}
			},
		},
		{
			name: "get reference", path: v1.BasePath + "/images:resolve?reference=repo%3Atag",
			configure: func(service *fakeImageService) {
				service.getHook = func(v1.RequestContext, v1.GetImageRequest) (v1.ImageResponse, error) {
					image := newTransportImage(transportManifestDigest, "repo:tag")
					operation := newTransportOperation("operation-in-read", "import", image.Digest)
					return v1.ImageResponse{Image: image, Operation: &operation}, nil
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service.ensureHook = nil
			service.getHook = nil
			test.configure(service)
			response := sendImageRequest(t, socketPath, http.MethodGet, test.path, "", "request-read-operation", "")
			requireImageAPIError(t, response, http.StatusInternalServerError, v1.CodeInternal, "operation")
		})
	}
}
