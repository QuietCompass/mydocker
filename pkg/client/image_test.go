package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
)

// TestImageClientEndpointsAndCorrelation verifies every M4A Image call uses the
// canonical route, selector encoding, body shape, and operation identity.
func TestImageClientEndpointsAndCorrelation(t *testing.T) {
	digestA := imageTestDigest('a')
	digestB := imageTestDigest('b')
	digestC := imageTestDigest('c')
	reference := "registry.example/my/image:latest"

	t.Run("import", func(t *testing.T) {
		input := v1.ImportImageRequest{LayoutID: "fixture-layout", ManifestDigest: digestB, Reference: reference}
		transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if request.Method != http.MethodPost || request.URL.EscapedPath() != v1.BasePath+"/images:import" || request.URL.RawQuery != "" {
				t.Fatalf("ImportImage request = %s %s?%s", request.Method, request.URL.EscapedPath(), request.URL.RawQuery)
			}
			if request.Header.Get(v1.HeaderOperationID) != "operation-image-import" {
				t.Fatalf("ImportImage operation ID = %q", request.Header.Get(v1.HeaderOperationID))
			}
			var received v1.ImportImageRequest
			if err := json.NewDecoder(request.Body).Decode(&received); err != nil {
				t.Fatalf("decode ImportImage request: %v", err)
			}
			if received != input {
				t.Fatalf("ImportImage body = %#v, want %#v", received, input)
			}
			response := validImageResponse(digestB, []string{reference})
			response.Operation = imageMutationOperation("operation-image-import", "import", digestB)
			return successfulResponse(t, request, http.StatusCreated, response), nil
		})
		apiClient := imageTestClient(transport)
		response, err := apiClient.ImportImage(context.Background(), "operation-image-import", input)
		if err != nil {
			t.Fatalf("ImportImage() error = %v", err)
		}
		if response.Image.Digest != digestB {
			t.Fatalf("ImportImage() digest = %q, want %q", response.Image.Digest, digestB)
		}
	})

	t.Run("ensure", func(t *testing.T) {
		transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if request.Method != http.MethodGet || request.URL.EscapedPath() != v1.BasePath+"/images/"+digestB+":ensure" || request.URL.RawQuery != "" {
				t.Fatalf("EnsureImage request = %s %s?%s", request.Method, request.URL.EscapedPath(), request.URL.RawQuery)
			}
			assertImageReadRequest(t, request)
			return successfulResponse(t, request, http.StatusOK, withImageInventory(validImageResponse(digestB, []string{reference}))), nil
		})
		response, err := imageTestClient(transport).EnsureImage(context.Background(), digestB)
		if err != nil {
			t.Fatalf("EnsureImage() error = %v", err)
		}
		if response.Image.Digest != digestB {
			t.Fatalf("EnsureImage() digest = %q, want %q", response.Image.Digest, digestB)
		}
	})

	t.Run("get digest", func(t *testing.T) {
		transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if request.Method != http.MethodGet || request.URL.EscapedPath() != v1.BasePath+"/images/"+digestB || request.URL.RawQuery != "" {
				t.Fatalf("GetImage(digest) request = %s %s?%s", request.Method, request.URL.EscapedPath(), request.URL.RawQuery)
			}
			assertImageReadRequest(t, request)
			return successfulResponse(t, request, http.StatusOK, validImageResponse(digestB, []string{reference})), nil
		})
		response, err := imageTestClient(transport).GetImage(context.Background(), v1.GetImageRequest{Digest: digestB})
		if err != nil {
			t.Fatalf("GetImage(digest) error = %v", err)
		}
		if response.Image.Digest != digestB {
			t.Fatalf("GetImage(digest) digest = %q, want %q", response.Image.Digest, digestB)
		}
	})

	t.Run("get reference", func(t *testing.T) {
		transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if request.Method != http.MethodGet || request.URL.EscapedPath() != v1.BasePath+"/images:resolve" || request.URL.Query().Get("reference") != reference {
				t.Fatalf("GetImage(reference) request = %s %s?%s", request.Method, request.URL.EscapedPath(), request.URL.RawQuery)
			}
			assertImageReadRequest(t, request)
			return successfulResponse(t, request, http.StatusOK, validImageResponse(digestB, []string{reference})), nil
		})
		response, err := imageTestClient(transport).GetImage(context.Background(), v1.GetImageRequest{Reference: reference})
		if err != nil {
			t.Fatalf("GetImage(reference) error = %v", err)
		}
		if response.Image.Digest != digestB {
			t.Fatalf("GetImage(reference) digest = %q, want %q", response.Image.Digest, digestB)
		}
	})

	t.Run("list", func(t *testing.T) {
		transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if request.Method != http.MethodGet || request.URL.EscapedPath() != v1.BasePath+"/images" || request.URL.Query().Get("after") != digestA || request.URL.Query().Get("limit") != "2" {
				t.Fatalf("ListImages request = %s %s?%s", request.Method, request.URL.EscapedPath(), request.URL.RawQuery)
			}
			assertImageReadRequest(t, request)
			response := v1.ImageListResponse{
				Images:          []v1.Image{validImageResponse(digestB, nil).Image, validImageResponse(digestC, nil).Image},
				NextAfterDigest: digestC,
				HasMore:         true,
			}
			return successfulResponse(t, request, http.StatusOK, response), nil
		})
		response, err := imageTestClient(transport).ListImages(context.Background(), digestA, 2)
		if err != nil {
			t.Fatalf("ListImages() error = %v", err)
		}
		if len(response.Images) != 2 || response.NextAfterDigest != digestC || !response.HasMore {
			t.Fatalf("ListImages() = %#v", response)
		}
	})

	t.Run("remove digest", func(t *testing.T) {
		transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if request.Method != http.MethodDelete || request.URL.EscapedPath() != v1.BasePath+"/images/"+digestB || request.URL.RawQuery != "" {
				t.Fatalf("RemoveImage(digest) request = %s %s?%s", request.Method, request.URL.EscapedPath(), request.URL.RawQuery)
			}
			assertEmptyJSONObject(t, request)
			operation := imageMutationOperation("operation-image-remove-digest", "delete", digestB)
			return successfulResponse(t, request, http.StatusOK, v1.OperationResponse{Operation: *operation}), nil
		})
		response, err := imageTestClient(transport).RemoveImage(context.Background(), "operation-image-remove-digest", v1.RemoveImageRequest{Digest: digestB})
		if err != nil {
			t.Fatalf("RemoveImage(digest) error = %v", err)
		}
		if response.Operation.Target.ID != digestB {
			t.Fatalf("RemoveImage(digest) target = %q, want %q", response.Operation.Target.ID, digestB)
		}
	})

	t.Run("remove reference", func(t *testing.T) {
		transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if request.Method != http.MethodDelete || request.URL.EscapedPath() != v1.BasePath+"/images:resolve" || request.URL.Query().Get("reference") != reference {
				t.Fatalf("RemoveImage(reference) request = %s %s?%s", request.Method, request.URL.EscapedPath(), request.URL.RawQuery)
			}
			assertEmptyJSONObject(t, request)
			operation := imageMutationOperation("operation-image-remove-reference", "delete", digestB)
			return successfulResponse(t, request, http.StatusOK, v1.OperationResponse{Operation: *operation}), nil
		})
		response, err := imageTestClient(transport).RemoveImage(context.Background(), "operation-image-remove-reference", v1.RemoveImageRequest{Reference: reference})
		if err != nil {
			t.Fatalf("RemoveImage(reference) error = %v", err)
		}
		if response.Operation.Target.ID != digestB {
			t.Fatalf("RemoveImage(reference) target = %q, want %q", response.Operation.Target.ID, digestB)
		}
	})

	t.Run("remove absent reference", func(t *testing.T) {
		transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if request.Method != http.MethodDelete || request.URL.EscapedPath() != v1.BasePath+"/images:resolve" || request.URL.Query().Get("reference") != reference {
				t.Fatalf("RemoveImage(absent reference) request = %s %s?%s", request.Method, request.URL.EscapedPath(), request.URL.RawQuery)
			}
			assertEmptyJSONObject(t, request)
			operation := imageMutationOperation("operation-image-remove-absent-reference", "delete", digestB)
			operation.Target = v1.ResourceRef{Kind: "image_reference", ID: reference}
			operation.Result = "noop"
			return successfulResponse(t, request, http.StatusOK, v1.OperationResponse{Operation: *operation}), nil
		})
		response, err := imageTestClient(transport).RemoveImage(context.Background(), "operation-image-remove-absent-reference", v1.RemoveImageRequest{Reference: reference})
		if err != nil {
			t.Fatalf("RemoveImage(absent reference) error = %v", err)
		}
		if response.Operation.Target != (v1.ResourceRef{Kind: "image_reference", ID: reference}) || response.Operation.Result != "noop" {
			t.Fatalf("RemoveImage(absent reference) = %#v", response)
		}
	})
}

// TestImageClientRejectsInvalidInputLocally verifies selector ambiguity,
// malformed digests, and unbounded pages never reach the transport.
func TestImageClientRejectsInvalidInputLocally(t *testing.T) {
	attempts := 0
	transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		attempts++
		return nil, io.ErrUnexpectedEOF
	})
	apiClient := imageTestClient(transport)
	digest := imageTestDigest('a')
	tests := []struct {
		name string
		call func() error
	}{
		{name: "get empty selector", call: func() error { _, err := apiClient.GetImage(context.Background(), v1.GetImageRequest{}); return err }},
		{name: "get double selector", call: func() error {
			_, err := apiClient.GetImage(context.Background(), v1.GetImageRequest{Digest: digest, Reference: "example:latest"})
			return err
		}},
		{name: "ensure malformed digest", call: func() error { _, err := apiClient.EnsureImage(context.Background(), "sha256:ABC"); return err }},
		{name: "list malformed after", call: func() error { _, err := apiClient.ListImages(context.Background(), "sha256:nope", 1); return err }},
		{name: "list zero limit", call: func() error { _, err := apiClient.ListImages(context.Background(), "", 0); return err }},
		{name: "list oversized limit", call: func() error { _, err := apiClient.ListImages(context.Background(), "", 101); return err }},
		{name: "remove empty selector", call: func() error {
			_, err := apiClient.RemoveImage(context.Background(), "operation-remove", v1.RemoveImageRequest{})
			return err
		}},
		{name: "import malformed layout", call: func() error {
			_, err := apiClient.ImportImage(context.Background(), "operation-import", v1.ImportImageRequest{LayoutID: "bad/layout"})
			return err
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.call(); err == nil {
				t.Fatal("Image client call error = nil, want local validation failure")
			}
		})
	}
	if attempts != 0 {
		t.Fatalf("transport attempts = %d, want zero", attempts)
	}
}

// TestImageClientRejectsContextMismatchesWithoutRetry verifies schema-valid
// responses cannot cross the caller's operation, selector, or page boundary.
func TestImageClientRejectsContextMismatchesWithoutRetry(t *testing.T) {
	digestA := imageTestDigest('a')
	digestB := imageTestDigest('b')
	digestC := imageTestDigest('c')
	reference := "example.test/image:latest"
	tests := []struct {
		name     string
		status   int
		response func() any
		call     func(*Client) error
	}{
		{
			name: "import operation", status: http.StatusCreated,
			response: func() any {
				response := validImageResponse(digestB, []string{reference})
				response.Operation = imageMutationOperation("operation-other", "import", digestB)
				return response
			},
			call: func(apiClient *Client) error {
				_, err := apiClient.ImportImage(context.Background(), "operation-import", v1.ImportImageRequest{LayoutID: "layout", ManifestDigest: digestB, Reference: reference})
				return err
			},
		},
		{
			name: "import manifest", status: http.StatusCreated,
			response: func() any {
				response := validImageResponse(digestC, []string{reference})
				response.Operation = imageMutationOperation("operation-import", "import", digestC)
				return response
			},
			call: func(apiClient *Client) error {
				_, err := apiClient.ImportImage(context.Background(), "operation-import", v1.ImportImageRequest{LayoutID: "layout", ManifestDigest: digestB, Reference: reference})
				return err
			},
		},
		{
			name: "import reference", status: http.StatusCreated,
			response: func() any {
				response := validImageResponse(digestB, nil)
				response.Operation = imageMutationOperation("operation-import", "import", digestB)
				return response
			},
			call: func(apiClient *Client) error {
				_, err := apiClient.ImportImage(context.Background(), "operation-import", v1.ImportImageRequest{LayoutID: "layout", ManifestDigest: digestB, Reference: reference})
				return err
			},
		},
		{
			name: "ensure digest", status: http.StatusOK,
			response: func() any { return withImageInventory(validImageResponse(digestC, nil)) },
			call: func(apiClient *Client) error {
				_, err := apiClient.EnsureImage(context.Background(), digestB)
				return err
			},
		},
		{
			name: "ensure inventory", status: http.StatusOK,
			response: func() any { return validImageResponse(digestB, nil) },
			call: func(apiClient *Client) error {
				_, err := apiClient.EnsureImage(context.Background(), digestB)
				return err
			},
		},
		{
			name: "get reference", status: http.StatusOK,
			response: func() any { return validImageResponse(digestB, nil) },
			call: func(apiClient *Client) error {
				_, err := apiClient.GetImage(context.Background(), v1.GetImageRequest{Reference: reference})
				return err
			},
		},
		{
			name: "read mutation", status: http.StatusOK,
			response: func() any {
				response := validImageResponse(digestB, nil)
				response.Operation = imageMutationOperation("operation-import", "import", digestB)
				return response
			},
			call: func(apiClient *Client) error {
				_, err := apiClient.GetImage(context.Background(), v1.GetImageRequest{Digest: digestB})
				return err
			},
		},
		{
			name: "list overlap", status: http.StatusOK,
			response: func() any {
				return v1.ImageListResponse{Images: []v1.Image{validImageResponse(digestA, nil).Image}, NextAfterDigest: digestA}
			},
			call: func(apiClient *Client) error {
				_, err := apiClient.ListImages(context.Background(), digestA, 1)
				return err
			},
		},
		{
			name: "list overflow", status: http.StatusOK,
			response: func() any {
				return v1.ImageListResponse{
					Images:          []v1.Image{validImageResponse(digestB, nil).Image, validImageResponse(digestC, nil).Image},
					NextAfterDigest: digestC,
					HasMore:         true,
				}
			},
			call: func(apiClient *Client) error {
				_, err := apiClient.ListImages(context.Background(), digestA, 1)
				return err
			},
		},
		{
			name: "list short has more", status: http.StatusOK,
			response: func() any {
				return v1.ImageListResponse{Images: []v1.Image{validImageResponse(digestB, nil).Image}, NextAfterDigest: digestB, HasMore: true}
			},
			call: func(apiClient *Client) error {
				_, err := apiClient.ListImages(context.Background(), digestA, 2)
				return err
			},
		},
		{
			name: "remove digest target", status: http.StatusOK,
			response: func() any {
				return v1.OperationResponse{Operation: *imageMutationOperation("operation-remove", "delete", digestC)}
			},
			call: func(apiClient *Client) error {
				_, err := apiClient.RemoveImage(context.Background(), "operation-remove", v1.RemoveImageRequest{Digest: digestB})
				return err
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			attempts := 0
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				attempts++
				return successfulResponse(t, request, test.status, test.response()), nil
			})
			apiClient := newWithTransport(
				Config{Timeout: time.Second, TransportRetries: 1, MaxResponseBytes: 1 << 20},
				transport,
				func() (string, error) { return "request-image", nil },
			)
			if err := test.call(apiClient); err == nil {
				t.Fatal("Image client call error = nil, want contextual response rejection")
			}
			if attempts != 1 {
				t.Fatalf("transport attempts = %d, want one semantic rejection without retry", attempts)
			}
		})
	}
}

// imageTestClient builds one deterministic client with enough response budget
// for complete Image projections.
func imageTestClient(transport http.RoundTripper) *Client {
	return newWithTransport(
		Config{Timeout: time.Second, MaxResponseBytes: 1 << 20},
		transport,
		func() (string, error) { return "request-image", nil },
	)
}

// imageTestDigest constructs a canonical digest whose lexical order follows the
// supplied lowercase hexadecimal character.
func imageTestDigest(character byte) string {
	return "sha256:" + strings.Repeat(string(character), 64)
}

// validImageResponse constructs one schema-valid available Image without a
// mutation operation so endpoint tests can add only the operation they expect.
func validImageResponse(digest string, references []string) v1.ImageResponse {
	return v1.ImageResponse{Image: v1.Image{
		Digest: digest,
		Manifest: v1.ImageDescriptor{
			MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: digest, Size: 512,
		},
		Config: v1.ImageDescriptor{
			MediaType: "application/vnd.oci.image.config.v1+json", Digest: imageTestDigest('d'), Size: 256,
		},
		Layers: []v1.ImageDescriptor{{
			MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", Digest: imageTestDigest('e'), Size: 1024,
		}},
		DiffIDs:      []string{imageTestDigest('f')},
		ChainID:      imageTestDigest('f'),
		References:   append([]string(nil), references...),
		OS:           "linux",
		Architecture: "amd64",
		Availability: "available",
		CreatedAt:    time.Unix(1, 0).UTC(),
	}}
}

// withImageInventory adds one schema-valid path-free storage observation to an
// Image response used specifically by EnsureImage transport tests.
func withImageInventory(response v1.ImageResponse) v1.ImageResponse {
	response.Inventory = &v1.ImageInventory{
		ContentLogicalBytes: 1792, ContentUniqueBytes: 1792,
		UnpackedApparentBytes: 512, UnpackedAllocatedBytes: 4096, UnpackedInodes: 3,
	}
	return response
}

// imageMutationOperation constructs one terminal successful operation targeting
// an immutable Image manifest digest.
func imageMutationOperation(operationID, operationType, digest string) *v1.Operation {
	return &v1.Operation{
		ID: operationID, Type: operationType, Target: v1.ResourceRef{Kind: "image", ID: digest},
		Fingerprint: v1.RequestFingerprint{Version: 1, SHA256: strings.Repeat("1", 64)},
		State:       "succeeded",
		Stage:       "complete",
		Result:      "succeeded",
		Reason:      "none",
	}
}

// assertImageReadRequest verifies a side-effect-free Image request carries no
// operation identity or request body.
func assertImageReadRequest(t *testing.T, request *http.Request) {
	t.Helper()
	if operationID := request.Header.Get(v1.HeaderOperationID); operationID != "" {
		t.Fatalf("read-only Image operation ID = %q, want empty", operationID)
	}
	if request.Body == nil {
		return
	}
	payload, err := io.ReadAll(request.Body)
	if err != nil {
		t.Fatalf("read read-only Image body: %v", err)
	}
	if len(payload) != 0 {
		t.Fatalf("read-only Image body = %q, want empty", payload)
	}
}

// assertEmptyJSONObject verifies a deletion request carries the strict empty
// object required by the v1 server rather than an absent or null body.
func assertEmptyJSONObject(t *testing.T, request *http.Request) {
	t.Helper()
	payload, err := io.ReadAll(request.Body)
	if err != nil {
		t.Fatalf("read Image deletion body: %v", err)
	}
	if string(payload) != "{}" {
		t.Fatalf("Image deletion body = %q, want {}", payload)
	}
}
