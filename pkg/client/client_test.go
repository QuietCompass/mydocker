package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
)

// roundTripFunc adapts a deterministic test function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

// RoundTrip executes the injected transport behavior for one client attempt.
func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

// failingReadCloser models a response connection that disappears before any JSON can be read.
type failingReadCloser struct{}

// Read reports a truncated response body so the client must replay the same operation.
func (failingReadCloser) Read([]byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}

// Close completes the synthetic response body lifecycle without another error.
func (failingReadCloser) Close() error {
	return nil
}

// TestTransportRetryPreservesOperationID verifies a lost response gets a fresh request ID but the same body and operation identity.
func TestTransportRetryPreservesOperationID(t *testing.T) {
	var operationIDs []string
	var requestIDs []string
	var bodies []string
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		payload, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatalf("read request body: %v", err)
		}
		operationIDs = append(operationIDs, request.Header.Get(v1.HeaderOperationID))
		requestIDs = append(requestIDs, request.Header.Get(v1.HeaderRequestID))
		bodies = append(bodies, string(payload))
		if len(operationIDs) == 1 {
			return nil, io.ErrUnexpectedEOF
		}
		response := validSandboxMutationResponse("operation-one", "sandbox-one")
		return successfulResponse(t, request, http.StatusCreated, response), nil
	})
	requestIDsToIssue := []string{"request-one", "request-two"}
	nextRequestID := func() (string, error) {
		value := requestIDsToIssue[0]
		requestIDsToIssue = requestIDsToIssue[1:]
		return value, nil
	}
	config := Config{Timeout: time.Second, TransportRetries: 1, MaxResponseBytes: 4096}
	client := newWithTransport(config, transport, nextRequestID)
	input := v1.CreateSandboxRequest{SandboxID: "sandbox-one", Spec: v1.SandboxSpec{Network: v1.NetworkIntent{Mode: "none"}}}
	response, err := client.CreateSandbox(context.Background(), "operation-one", input)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	if response.Sandbox.ID != "sandbox-one" {
		t.Fatalf("sandbox ID = %q", response.Sandbox.ID)
	}
	if len(operationIDs) != 2 || operationIDs[0] != "operation-one" || operationIDs[1] != operationIDs[0] {
		t.Fatalf("operation IDs = %v, want exact replay", operationIDs)
	}
	if requestIDs[0] == requestIDs[1] || requestIDs[0] != "request-one" || requestIDs[1] != "request-two" {
		t.Fatalf("request IDs = %v, want distinct transport attempts", requestIDs)
	}
	if bodies[0] != bodies[1] {
		t.Fatalf("retry body changed: %q != %q", bodies[0], bodies[1])
	}
}

// TestResponseLossRetryPreservesOperationID verifies a broken response body is replayed with the original durable identity.
func TestResponseLossRetryPreservesOperationID(t *testing.T) {
	var operationIDs []string
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		operationIDs = append(operationIDs, request.Header.Get(v1.HeaderOperationID))
		if len(operationIDs) == 1 {
			headers := make(http.Header)
			headers.Set("Content-Type", v1.MediaTypeJSON)
			headers.Set(v1.HeaderRequestID, request.Header.Get(v1.HeaderRequestID))
			headers.Set(v1.HeaderOperationID, request.Header.Get(v1.HeaderOperationID))
			return &http.Response{StatusCode: http.StatusCreated, Header: headers, Body: failingReadCloser{}}, nil
		}
		return successfulResponse(t, request, http.StatusCreated, validSandboxMutationResponse("operation-one", "sandbox-one")), nil
	})
	issued := 0
	client := newWithTransport(
		Config{Timeout: time.Second, TransportRetries: 1, MaxResponseBytes: 4096},
		transport,
		func() (string, error) {
			issued++
			return fmt.Sprintf("request-%d", issued), nil
		},
	)
	input := v1.CreateSandboxRequest{SandboxID: "sandbox-one", Spec: v1.SandboxSpec{Network: v1.NetworkIntent{Mode: "none"}}}
	if _, err := client.CreateSandbox(context.Background(), "operation-one", input); err != nil {
		t.Fatalf("CreateSandbox after response loss: %v", err)
	}
	if len(operationIDs) != 2 || operationIDs[0] != "operation-one" || operationIDs[1] != operationIDs[0] {
		t.Fatalf("operation IDs = %v, want exact replay", operationIDs)
	}
}

// TestTruncatedJSONRetryPreservesOperationID verifies orderly EOF in a partial
// success document is treated as ambiguous transport loss and replayed exactly.
func TestTruncatedJSONRetryPreservesOperationID(t *testing.T) {
	var operationIDs []string
	var requestIDs []string
	var bodies []string
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		payload, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatalf("read request body: %v", err)
		}
		operationIDs = append(operationIDs, request.Header.Get(v1.HeaderOperationID))
		requestIDs = append(requestIDs, request.Header.Get(v1.HeaderRequestID))
		bodies = append(bodies, string(payload))
		if len(operationIDs) == 1 {
			return rawResponse(request, http.StatusCreated, `{"sandbox":{"id":"sandbox-one"`), nil
		}
		return successfulResponse(t, request, http.StatusCreated, validSandboxMutationResponse("operation-one", "sandbox-one")), nil
	})
	issued := 0
	client := newWithTransport(
		Config{Timeout: time.Second, TransportRetries: 1, MaxResponseBytes: 4096},
		transport,
		func() (string, error) {
			issued++
			return fmt.Sprintf("request-%d", issued), nil
		},
	)
	input := v1.CreateSandboxRequest{SandboxID: "sandbox-one", Spec: v1.SandboxSpec{Network: v1.NetworkIntent{Mode: "none"}}}
	if _, err := client.CreateSandbox(context.Background(), "operation-one", input); err != nil {
		t.Fatalf("CreateSandbox after truncated JSON: %v", err)
	}
	if len(operationIDs) != 2 || operationIDs[0] != "operation-one" || operationIDs[1] != operationIDs[0] {
		t.Fatalf("operation IDs = %v, want exact replay", operationIDs)
	}
	if requestIDs[0] == requestIDs[1] || requestIDs[0] != "request-1" || requestIDs[1] != "request-2" {
		t.Fatalf("request IDs = %v, want distinct transport attempts", requestIDs)
	}
	if bodies[0] != bodies[1] {
		t.Fatalf("retry body changed: %q != %q", bodies[0], bodies[1])
	}
}

// TestTruncatedErrorEnvelopeIsTransportError verifies an incomplete error
// document is transport ambiguity rather than a trusted remote classification.
func TestTruncatedErrorEnvelopeIsTransportError(t *testing.T) {
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return rawResponse(request, http.StatusConflict, `{"error":{"code":"conflict"`), nil
	})
	client := newWithTransport(
		Config{Timeout: time.Second, MaxResponseBytes: 4096},
		transport,
		func() (string, error) { return "request-one", nil },
	)
	input := v1.CreateSandboxRequest{SandboxID: "sandbox-one", Spec: v1.SandboxSpec{Network: v1.NetworkIntent{Mode: "none"}}}
	_, err := client.CreateSandbox(context.Background(), "operation-one", input)
	var transportErr *TransportError
	if !errors.As(err, &transportErr) {
		t.Fatalf("error = %v, want TransportError", err)
	}
}

// TestSemanticSuccessResponseFailuresDoNotRetry verifies complete zero, wrong
// resource, and wrong operation documents fail closed after one transport attempt.
func TestSemanticSuccessResponseFailuresDoNotRetry(t *testing.T) {
	tests := []struct {
		name    string
		payload string
	}{
		{name: "zero response", payload: `{}`},
		{name: "wrong Sandbox", payload: marshalTestJSON(t, validSandboxMutationResponse("operation-one", "sandbox-other"))},
		{name: "wrong operation", payload: marshalTestJSON(t, validSandboxMutationResponse("operation-other", "sandbox-one"))},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			attempts := 0
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				attempts++
				return rawResponse(request, http.StatusCreated, test.payload), nil
			})
			issued := 0
			client := newWithTransport(
				Config{Timeout: time.Second, TransportRetries: 1, MaxResponseBytes: 4096},
				transport,
				func() (string, error) {
					issued++
					return fmt.Sprintf("request-%d", issued), nil
				},
			)
			input := v1.CreateSandboxRequest{SandboxID: "sandbox-one", Spec: v1.SandboxSpec{Network: v1.NetworkIntent{Mode: "none"}}}
			if _, err := client.CreateSandbox(context.Background(), "operation-one", input); err == nil {
				t.Fatal("CreateSandbox error = nil, want semantic response rejection")
			} else {
				var transportErr *TransportError
				if errors.As(err, &transportErr) {
					t.Fatalf("error = %v, want fail-closed semantic error", err)
				}
			}
			if attempts != 1 || issued != 1 {
				t.Fatalf("attempts/request IDs = %d/%d, want no retry", attempts, issued)
			}
		})
	}
}

// TestRemoteErrorMapping verifies a typed envelope reaches callers with stable code and exit status.
func TestRemoteErrorMapping(t *testing.T) {
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		envelope := v1.ErrorEnvelope{
			Error:     v1.ErrorDetail{Code: v1.CodeNotFound, Message: "sandbox does not exist"},
			RequestID: request.Header.Get(v1.HeaderRequestID),
		}
		return successfulResponse(t, request, http.StatusNotFound, envelope), nil
	})
	client := newWithTransport(
		Config{Timeout: time.Second, MaxResponseBytes: 4096},
		transport,
		func() (string, error) { return "request-one", nil },
	)
	_, err := client.GetSandbox(context.Background(), "missing")
	var remote *RemoteError
	if !errors.As(err, &remote) {
		t.Fatalf("error = %v, want RemoteError", err)
	}
	if remote.Code() != v1.CodeNotFound || ExitStatus(err) != 3 {
		t.Fatalf("remote code/status = %q/%d", remote.Code(), ExitStatus(err))
	}
}

// TestRetentionErrorHelpers verifies callers can branch on bounded-history
// outcomes without parsing status codes or human-readable daemon messages.
func TestRetentionErrorHelpers(t *testing.T) {
	tests := []struct {
		name    string
		code    v1.ErrorCode
		matches func(error) bool
		exit    int
	}{
		{name: "operation expired", code: v1.CodeOperationExpired, matches: IsOperationExpired, exit: 4},
		{name: "resume gap", code: v1.CodeResumeGap, matches: IsResumeGap, exit: 4},
		{name: "resource exhausted", code: v1.CodeResourceExhausted, matches: IsResourceExhausted, exit: 5},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := &RemoteError{
				StatusCode: v1.HTTPStatus(test.code),
				Envelope: v1.ErrorEnvelope{Error: v1.ErrorDetail{
					Code: test.code, Message: string(test.code), Retryable: false,
				}},
			}
			if CodeOf(err) != test.code || !test.matches(err) || ExitStatus(err) != test.exit {
				t.Fatalf("retention error code/match/status = %q/%t/%d, want %q/true/%d",
					CodeOf(err), test.matches(err), ExitStatus(err), test.code, test.exit)
			}
		})
	}
}

// TestStrictResponseRejectsUnknownFields verifies schema drift cannot be silently ignored by clients.
func TestStrictResponseRejectsUnknownFields(t *testing.T) {
	attempts := 0
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		attempts++
		headers := make(http.Header)
		headers.Set("Content-Type", v1.MediaTypeJSON)
		headers.Set(v1.HeaderRequestID, request.Header.Get(v1.HeaderRequestID))
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     headers,
			Body:       io.NopCloser(strings.NewReader(`{"sandboxes":[],"unexpected EOF":true}`)),
		}, nil
	})
	client := newWithTransport(
		Config{Timeout: time.Second, TransportRetries: 1, MaxResponseBytes: 4096},
		transport,
		func() (string, error) { return fmt.Sprintf("request-%d", attempts+1), nil },
	)
	if _, err := client.ListSandboxes(context.Background()); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("error = %v, want unknown-field rejection", err)
	}
	if attempts != 1 {
		t.Fatalf("transport attempts = %d, want semantic unknown-field failure without retry", attempts)
	}
}

// TestGetContainerFilesystemUsageUsesReadOnlyEndpoint verifies the exact
// Container path, query-only Attempt binding, empty body, and read correlation contract.
func TestGetContainerFilesystemUsageUsesReadOnlyEndpoint(t *testing.T) {
	const (
		containerID = "container-one"
		attemptID   = "attempt+one?x=y&z"
	)
	fixture := validClientFilesystemUsageResponse(containerID, attemptID)
	calls := 0
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		if request.Method != http.MethodGet || request.URL.EscapedPath() != v1.BasePath+"/containers/"+containerID+"/filesystem-usage" {
			t.Fatalf("filesystem usage request = %s %s", request.Method, request.URL.EscapedPath())
		}
		query := request.URL.Query()
		if len(query) != 1 || len(query["attempt_id"]) != 1 || query.Get("attempt_id") != attemptID {
			t.Fatalf("filesystem usage query = %#v, want one exact Attempt identity", query)
		}
		if request.URL.RawQuery == "attempt_id="+attemptID {
			t.Fatalf("filesystem usage query was not escaped: %q", request.URL.RawQuery)
		}
		if request.Header.Get(v1.HeaderOperationID) != "" || request.Header.Get("Content-Type") != "" {
			t.Fatalf("read-only headers operation=%q content-type=%q", request.Header.Get(v1.HeaderOperationID), request.Header.Get("Content-Type"))
		}
		if request.Body != nil || request.ContentLength != 0 || len(request.TransferEncoding) != 0 {
			t.Fatalf("read-only body = %#v length=%d transfer=%v", request.Body, request.ContentLength, request.TransferEncoding)
		}
		return successfulResponse(t, request, http.StatusOK, fixture), nil
	})
	apiClient := newWithTransport(
		Config{Timeout: time.Second, MaxResponseBytes: 4096}, transport,
		func() (string, error) { return "request-filesystem-usage", nil },
	)
	response, err := apiClient.GetContainerFilesystemUsage(context.Background(), containerID, attemptID)
	if err != nil {
		t.Fatalf("GetContainerFilesystemUsage() error = %v", err)
	}
	if calls != 1 || response.ContainerID != containerID || response.AttemptID != attemptID ||
		response.FilesystemInstanceID != fixture.FilesystemInstanceID || response.Usage != fixture.Usage {
		t.Fatalf("GetContainerFilesystemUsage() calls/response = %d/%#v", calls, response)
	}
}

// TestGetContainerFilesystemUsageRejectsIdentityAliases verifies a semantically
// valid response cannot substitute either member of the requested Container/Attempt pair.
func TestGetContainerFilesystemUsageRejectsIdentityAliases(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*v1.ContainerFilesystemUsageResponse)
	}{
		{name: "different Container", mutate: func(response *v1.ContainerFilesystemUsageResponse) { response.ContainerID = "container-other" }},
		{name: "different Attempt", mutate: func(response *v1.ContainerFilesystemUsageResponse) { response.AttemptID = "attempt-other" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := validClientFilesystemUsageResponse("container-one", "attempt-one")
			test.mutate(&fixture)
			calls := 0
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				calls++
				return successfulResponse(t, request, http.StatusOK, fixture), nil
			})
			apiClient := newWithTransport(
				Config{Timeout: time.Second, TransportRetries: 1, MaxResponseBytes: 4096}, transport,
				func() (string, error) { return fmt.Sprintf("request-filesystem-alias-%d", calls+1), nil },
			)
			if _, err := apiClient.GetContainerFilesystemUsage(context.Background(), "container-one", "attempt-one"); err == nil || !strings.Contains(err.Error(), "different Container Attempt") {
				t.Fatalf("GetContainerFilesystemUsage() error = %v, want identity-alias rejection", err)
			}
			if calls != 1 {
				t.Fatalf("semantic identity failure attempts = %d, want no retry", calls)
			}
		})
	}
}

// TestGetContainerFilesystemUsageRejectsUnsafeWireEvidence verifies strict
// decoding and semantic validation reject hidden schema and host-path material without retry.
func TestGetContainerFilesystemUsageRejectsUnsafeWireEvidence(t *testing.T) {
	valid := marshalTestJSON(t, validClientFilesystemUsageResponse("container-one", "attempt-one"))
	tests := []struct {
		name    string
		payload string
		want    string
	}{
		{
			name:    "unknown path field",
			payload: strings.Replace(valid, `{"container_id"`, `{"upperdir":"/host/secret","container_id"`, 1),
			want:    "unknown field",
		},
		{
			name:    "case-aliased field",
			payload: strings.Replace(valid, `"container_id"`, `"Container_ID"`, 1),
			want:    "canonical field name",
		},
		{
			name:    "path-bearing option name",
			payload: strings.Replace(valid, `"lowerdir","upperdir","workdir"`, `"lowerdir=/host/lower","upperdir","workdir"`, 1),
			want:    "option names",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				calls++
				return rawResponse(request, http.StatusOK, test.payload), nil
			})
			apiClient := newWithTransport(
				Config{Timeout: time.Second, TransportRetries: 1, MaxResponseBytes: 4096}, transport,
				func() (string, error) { return fmt.Sprintf("request-filesystem-wire-%d", calls+1), nil },
			)
			if _, err := apiClient.GetContainerFilesystemUsage(context.Background(), "container-one", "attempt-one"); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("GetContainerFilesystemUsage() error = %v, want %q", err, test.want)
			}
			if calls != 1 {
				t.Fatalf("unsafe response attempts = %d, want no retry", calls)
			}
		})
	}
}

// TestInfoUsesOriginalReadOnlyV1Schema verifies the new client accepts the legacy response and emits no storage field.
func TestInfoUsesOriginalReadOnlyV1Schema(t *testing.T) {
	modified := false
	valid := v1.InfoResponse{
		DaemonBuild: v1.DaemonBuildIdentity{
			Source: v1.DaemonBuildIdentitySource, VCSRevision: "revision-one", VCSModified: &modified,
		},
	}
	t.Run("legacy response", func(t *testing.T) {
		transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if request.Method != http.MethodGet || request.URL.EscapedPath() != v1.BasePath+"/info" || request.Header.Get(v1.HeaderOperationID) != "" {
				t.Fatalf("Info request = %s %s operation=%q", request.Method, request.URL.EscapedPath(), request.Header.Get(v1.HeaderOperationID))
			}
			return rawResponse(request, http.StatusOK, `{"daemon_build":{"source":"daemon_binary_go_build_info","unavailable":false,"vcs_revision":"revision-one","vcs_modified":false}}`), nil
		})
		apiClient := newWithTransport(
			Config{Timeout: time.Second, MaxResponseBytes: 4096}, transport,
			func() (string, error) { return "request-info", nil },
		)
		response, err := apiClient.Info(context.Background())
		if err != nil {
			t.Fatalf("Info() error = %v", err)
		}
		if response.DaemonBuild.VCSRevision != "revision-one" {
			t.Fatalf("Info() = %#v", response)
		}
	})
	encoded, err := json.Marshal(valid)
	if err != nil {
		t.Fatalf("json.Marshal(InfoResponse) error = %v", err)
	}
	if strings.Contains(string(encoded), "managed_storage") {
		t.Fatalf("InfoResponse changed the legacy strict schema: %s", encoded)
	}
	t.Run("invalid response", func(t *testing.T) {
		transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
			return rawResponse(request, http.StatusOK, `{"daemon_build":{"source":"daemon_binary_go_build_info","unavailable":false,"vcs_revision":"unknown","vcs_modified":false}}`), nil
		})
		apiClient := newWithTransport(
			Config{Timeout: time.Second, MaxResponseBytes: 4096}, transport,
			func() (string, error) { return "request-info", nil },
		)
		if _, err := apiClient.Info(context.Background()); err == nil || !strings.Contains(err.Error(), "usable VCS revision") {
			t.Fatalf("Info() error = %v, want semantic identity rejection", err)
		}
	})
	t.Run("storage extension rejected", func(t *testing.T) {
		transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
			return rawResponse(request, http.StatusOK, `{"daemon_build":{"source":"daemon_binary_go_build_info","unavailable":false,"vcs_revision":"revision-one","vcs_modified":false},"managed_storage":{}}`), nil
		})
		apiClient := newWithTransport(
			Config{Timeout: time.Second, MaxResponseBytes: 4096}, transport,
			func() (string, error) { return "request-info-closed-schema", nil },
		)
		if _, err := apiClient.Info(context.Background()); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("Info() error = %v, want closed legacy schema rejection", err)
		}
	})
}

// TestStorageInfoUsesIndependentReadOnlyEndpointAndClonesEvidence verifies strict path-free provenance has its own v1 schema and ownership boundary.
func TestStorageInfoUsesIndependentReadOnlyEndpointAndClonesEvidence(t *testing.T) {
	location := v1.ManagedStorageLocationIdentity{
		Filesystem: "ext4", MountOptions: []string{"relatime", "rw"}, SuperOptionsSHA256: "sha256:" + strings.Repeat("0", 64),
		Device: v1.ManagedStorageDeviceIdentity{Major: 8, Minor: 1, Model: "QEMU HARDDISK", ModelSource: v1.ManagedStorageModelSourceSysfs},
	}
	valid := v1.StorageInfoResponse{ManagedStorage: v1.ManagedStorageIdentity{
		Source: v1.ManagedStorageIdentitySource, ImageRoot: &location,
		OCILayouts: []v1.OCIManagedStorageIdentity{{LayoutID: "layout-one", Storage: location}},
	}}
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodGet || request.URL.EscapedPath() != v1.BasePath+"/storage-info" || request.Header.Get(v1.HeaderOperationID) != "" {
			t.Fatalf("StorageInfo request = %s %s operation=%q", request.Method, request.URL.EscapedPath(), request.Header.Get(v1.HeaderOperationID))
		}
		return successfulResponse(t, request, http.StatusOK, valid), nil
	})
	apiClient := newWithTransport(
		Config{Timeout: time.Second, MaxResponseBytes: 4096}, transport,
		func() (string, error) { return "request-storage-info", nil },
	)
	response, err := apiClient.StorageInfo(context.Background())
	if err != nil {
		t.Fatalf("StorageInfo() error = %v", err)
	}
	response.ManagedStorage.ImageRoot.MountOptions[0] = "ro"
	response.ManagedStorage.OCILayouts[0].Storage.MountOptions[0] = "ro"
	if valid.ManagedStorage.ImageRoot.MountOptions[0] != "relatime" || valid.ManagedStorage.OCILayouts[0].Storage.MountOptions[0] != "relatime" {
		t.Fatalf("StorageInfo() response aliased caller fixture: response=%#v fixture=%#v", response, valid)
	}
}

// TestStorageInfoRejectsUnsafeWireEvidence verifies its independent strict schema cannot hide host paths or untrusted provenance.
func TestStorageInfoRejectsUnsafeWireEvidence(t *testing.T) {
	for _, test := range []struct {
		name    string
		payload string
		want    string
	}{
		{
			name:    "unknown host path",
			payload: `{"managed_storage":{"source":"daemon_config_mountinfo_stat_sysfs","unavailable":true,"unavailable_reason":"storage_inspection_failed","host_path":"/secret"}}`,
			want:    "unknown field",
		},
		{
			name:    "untrusted source",
			payload: `{"managed_storage":{"source":"operator_claim","unavailable":true,"unavailable_reason":"storage_inspection_failed"}}`,
			want:    "identity source",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				return rawResponse(request, http.StatusOK, test.payload), nil
			})
			apiClient := newWithTransport(
				Config{Timeout: time.Second, TransportRetries: 1, MaxResponseBytes: 4096}, transport,
				func() (string, error) { return "request-storage-info-invalid", nil },
			)
			if _, err := apiClient.StorageInfo(context.Background()); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("StorageInfo() error = %v, want %q", err, test.want)
			}
		})
	}
}

// TestPaginationRejectsSkippedEventAndLogPositions verifies a response cannot
// advance an opaque resume position past data omitted from the returned page.
func TestPaginationRejectsSkippedEventAndLogPositions(t *testing.T) {
	eventAfter := v1.NewResumeToken(4)
	event := validClientEvent(6)
	eventResponse := v1.EventListResponse{
		Events: []v1.Event{event}, NextResumeToken: v1.NewResumeToken(event.Sequence),
	}
	if err := eventResponse.Validate(); err != nil {
		t.Fatalf("single-event DTO fixture should be valid without request context: %v", err)
	}
	if err := validateEventResponse(eventAfter, 10, eventResponse); err == nil {
		t.Fatal("validateEventResponse() accepted a missing sequence after the caller token")
	}

	logAfter, err := v1.NewLogCursor("container-one", "attempt-one", 4)
	if err != nil {
		t.Fatalf("NewLogCursor(after) error = %v", err)
	}
	frame := validClientLogFrame(6, 3, "stdout", []byte("skipped-frame"))
	next, err := v1.NewLogCursor(frame.ContainerID, frame.AttemptID, frame.Cursor)
	if err != nil {
		t.Fatalf("NewLogCursor(next) error = %v", err)
	}
	logResponse := v1.LogListResponse{Frames: []v1.LogFrame{frame}, NextCursor: next}
	if err := logResponse.Validate(); err != nil {
		t.Fatalf("single-frame DTO fixture should be valid without request context: %v", err)
	}
	if err := validateLogResponse(frame.ContainerID, frame.AttemptID, logAfter, 10, logResponse); err == nil {
		t.Fatal("validateLogResponse() accepted a missing cursor after the caller token")
	}
}

// successfulResponse builds a JSON response that echoes the transport correlation headers.
func successfulResponse(t *testing.T, request *http.Request, status int, value any) *http.Response {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal response: %v", err)
	}
	headers := make(http.Header)
	headers.Set("Content-Type", v1.MediaTypeJSON)
	headers.Set(v1.HeaderRequestID, request.Header.Get(v1.HeaderRequestID))
	if operationID := request.Header.Get(v1.HeaderOperationID); operationID != "" {
		headers.Set(v1.HeaderOperationID, operationID)
	}
	return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(strings.NewReader(string(payload)))}
}

// rawResponse builds a synthetic JSON response while allowing intentionally malformed body framing.
func rawResponse(request *http.Request, status int, payload string) *http.Response {
	headers := make(http.Header)
	headers.Set("Content-Type", v1.MediaTypeJSON)
	headers.Set(v1.HeaderRequestID, request.Header.Get(v1.HeaderRequestID))
	if operationID := request.Header.Get(v1.HeaderOperationID); operationID != "" {
		headers.Set(v1.HeaderOperationID, operationID)
	}
	return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(strings.NewReader(payload))}
}

// validSandboxMutationResponse constructs one complete terminal create result for client correlation tests.
func validSandboxMutationResponse(operationID, sandboxID string) v1.SandboxResponse {
	operation := v1.Operation{
		ID: operationID, Type: "create", Target: v1.ResourceRef{Kind: "sandbox", ID: sandboxID},
		Fingerprint: v1.RequestFingerprint{Version: 1, SHA256: strings.Repeat("a", 64)},
		State:       "succeeded",
		Stage:       "complete",
		Result:      "succeeded",
		Reason:      "none",
	}
	return v1.SandboxResponse{
		Sandbox: v1.Sandbox{
			ID: sandboxID, Spec: v1.SandboxSpec{Network: v1.NetworkIntent{Mode: "none"}},
			Status: v1.SandboxStatus{
				Phase: "ready", Generation: 1, ObservedGeneration: 1,
				LastObservation: v1.LifecycleObservation{OperationID: operationID, EventSequence: 1, Reason: "none"},
			},
		},
		Operation: &operation,
	}
}

// validClientFilesystemUsageResponse constructs one complete path-free
// writable-upper observation bound to the supplied Container/Attempt pair.
func validClientFilesystemUsageResponse(containerID, attemptID string) v1.ContainerFilesystemUsageResponse {
	return v1.ContainerFilesystemUsageResponse{
		ContainerID:          containerID,
		AttemptID:            attemptID,
		ImageDigest:          "sha256:" + strings.Repeat("a", 64),
		FilesystemInstanceID: "sha256:" + strings.Repeat("b", 64),
		ContainerPhase:       "created",
		Usage: v1.ContainerFilesystemUsage{
			Method: v1.FilesystemUsageMethodUniqueInodeLstatV1, Scope: v1.FilesystemUsageScopeOverlayWritableUpper,
			ApparentBytes: 21, AllocatedBytes: 4096, Inodes: 2,
		},
		MountProfile: v1.ContainerFilesystemMountProfile{
			Filesystem: v1.FilesystemMountProfileOverlay, ReadbackVerified: true, LowerdirCount: 1,
			OptionNames: []string{"lowerdir", "upperdir", "workdir"},
		},
	}
}

// marshalTestJSON serializes a complete semantic test document without hiding encoding failures.
func marshalTestJSON(t *testing.T, value any) string {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal test JSON: %v", err)
	}
	return string(payload)
}

// validClientEvent constructs one complete event for request-aware pagination tests.
func validClientEvent(sequence uint64) v1.Event {
	return v1.Event{
		Sequence: sequence, OperationID: "operation-event", Type: "create",
		Target:    v1.ResourceRef{Kind: "sandbox", ID: "sandbox-one"},
		Resources: []v1.ResourceRef{{Kind: "sandbox", ID: "sandbox-one"}},
		Stage:     "complete", Result: "succeeded", Reason: "none",
		OccurredAt: time.Unix(1, 0).UTC(), Generation: 1, ObservedGeneration: 1,
	}
}

// validClientLogFrame constructs one checksum-bound frame for request-aware cursor tests.
func validClientLogFrame(cursor, sequence uint64, stream string, payload []byte) v1.LogFrame {
	digest := sha256.Sum256(payload)
	return v1.LogFrame{
		ContainerID: "container-one", AttemptID: "attempt-one", Stream: stream,
		Cursor: cursor, Sequence: sequence, Payload: append([]byte(nil), payload...),
		PayloadSHA256: hex.EncodeToString(digest[:]),
	}
}
