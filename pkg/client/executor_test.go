package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	v1 "mydocker/api/runtime/v1"
)

// executorClientRequest contains an explicit public catalog selection whose
// immutable launch must survive transport retry and the successful response.
func executorClientRequest() v1.CreateContainerRequest {
	return v1.CreateContainerRequest{ContainerID: "container", AttemptID: "attempt", ImageDigest: "sha256:" + strings.Repeat("a", 64), Process: v1.ProcessSpec{Argv: []string{"/bin/executor", "serve"}, WorkingDirectory: "/workspace", Environment: []v1.EnvVar{{Name: "MODE", Value: "fixed"}}, Security: &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 200001, GID: 200002}, Executor: &v1.ExecutorSpec{ArtifactID: "approved"}}}
}

// executorClientResponse supplies a successful Created projection of the
// caller's original intent, without pretending that the fake transport ran E.
func executorClientResponse() v1.ContainerResponse {
	input := executorClientRequest()
	container := clientWaitSnapshot(input.ContainerID, input.AttemptID).Container
	container.Spec.RootFS, container.Spec.ImageDigest, container.Spec.Process = "", input.ImageDigest, input.Process
	container.Status.LastObservation = v1.LifecycleObservation{OperationID: "operation", EventSequence: 1, Reason: "none"}
	return v1.ContainerResponse{Container: container, Operation: &v1.Operation{ID: "operation", Type: "create", Target: v1.ResourceRef{Kind: "container", ID: input.ContainerID}, Fingerprint: v1.RequestFingerprint{Version: 1, SHA256: strings.Repeat("a", 64)}, State: "succeeded", Stage: "complete", Result: "succeeded", Reason: "none"}}
}

// TestExecutorAPIClientRetryKeepsIntent verifies response loss reuses the exact
// operation and selector-bearing body, with only a new transport request ID.
func TestExecutorAPIClientRetryKeepsIntent(t *testing.T) {
	var bodies [][]byte
	var requestIDs []string
	calls := 0
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		raw, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, raw)
		requestIDs = append(requestIDs, request.Header.Get(v1.HeaderRequestID))
		if request.Header.Get(v1.HeaderOperationID) != "operation" {
			t.Fatal("operation changed")
		}
		var decoded v1.CreateContainerRequest
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.Process.Executor == nil || decoded.Process.Executor.ArtifactID != "approved" {
			t.Fatal("selector lost on wire")
		}
		if calls == 1 {
			return nil, io.ErrUnexpectedEOF
		}
		return successfulResponse(t, request, http.StatusCreated, executorClientResponse()), nil
	})
	issued := 0
	client := newWithTransport(Config{Timeout: time.Second, TransportRetries: 1, MaxResponseBytes: 8192}, transport, func() (string, error) { issued++; return fmt.Sprintf("request-%d", issued), nil })
	response, err := client.CreateContainer(context.Background(), "operation", "sandbox", executorClientRequest())
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || !bytes.Equal(bodies[0], bodies[1]) || requestIDs[0] == requestIDs[1] || response.Container.Spec.Process.Executor.ArtifactID != "approved" {
		t.Fatal("retry changed identity or immutable intent")
	}
}

// TestExecutorAPIClientRejectsChangedIntent ensures an otherwise valid success
// cannot drop or substitute any part of the explicit approved launch.
func TestExecutorAPIClientRejectsChangedIntent(t *testing.T) {
	for name, mutate := range map[string]func(*v1.ContainerResponse){
		"selector lost":    func(r *v1.ContainerResponse) { r.Container.Spec.Process.Executor = nil },
		"selector changed": func(r *v1.ContainerResponse) { r.Container.Spec.Process.Executor.ArtifactID = "other" },
		"image":            func(r *v1.ContainerResponse) { r.Container.Spec.ImageDigest = "sha256:" + strings.Repeat("b", 64) },
		"argv":             func(r *v1.ContainerResponse) { r.Container.Spec.Process.Argv[1] = "other" },
		"env":              func(r *v1.ContainerResponse) { r.Container.Spec.Process.Environment[0].Value = "other" },
		"cwd":              func(r *v1.ContainerResponse) { r.Container.Spec.Process.WorkingDirectory = "/other" },
		"uid":              func(r *v1.ContainerResponse) { r.Container.Spec.Process.Security.UID++ },
		"gid":              func(r *v1.ContainerResponse) { r.Container.Spec.Process.Security.GID++ },
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			response := executorClientResponse()
			mutate(&response)
			if err := response.Validate(); err != nil {
				t.Fatalf("negative must be independently valid: %v", err)
			}
			client := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, roundTripFunc(func(request *http.Request) (*http.Response, error) {
				calls++
				return successfulResponse(t, request, http.StatusCreated, response), nil
			}), func() (string, error) { return "request", nil })
			if _, err := client.CreateContainer(context.Background(), "operation", "sandbox", executorClientRequest()); err == nil || calls != 1 {
				t.Fatalf("err=%v calls=%d", err, calls)
			}
		})
	}
	legacy := executorClientRequest()
	legacy.Process.Executor = nil
	if err := validateExecutorCreateResponse(legacy, executorClientResponse().Container); err == nil {
		t.Fatal("response silently introduced Executor")
	}
	legacy.Process.Argv = nil
	legacy.Process.WorkingDirectory = ""
	projection := executorClientResponse().Container
	projection.Spec.Process.Executor = nil
	if err := validateExecutorCreateResponse(legacy, projection); err != nil {
		t.Fatalf("legacy image defaults changed: %v", err)
	}
}

// TestExecutorAPIClientRejectsUnsafeResponseWire validates the real response
// decoder, including explicit-null downgrade and injected private authority.
func TestExecutorAPIClientRejectsUnsafeResponseWire(t *testing.T) {
	for _, member := range []string{`null`, `{"artifact_id":"approved","identity_lease_id":"lease"}`, `{"artifact_id":"approved","executable_sha256":"hash"}`, `{"Artifact_ID":"approved"}`} {
		calls := 0
		raw, err := json.Marshal(executorClientResponse())
		if err != nil {
			t.Fatal(err)
		}
		body := strings.Replace(string(raw), `{"artifact_id":"approved"}`, member, 1)
		if body == string(raw) {
			t.Fatal("negative fixture did not mutate selector")
		}
		client := newWithTransport(Config{Timeout: time.Second, TransportRetries: 2, MaxResponseBytes: 8192}, roundTripFunc(func(request *http.Request) (*http.Response, error) {
			calls++
			return rawResponse(request, http.StatusCreated, body), nil
		}), func() (string, error) { return "request", nil })
		if _, err := client.CreateContainer(context.Background(), "operation", "sandbox", executorClientRequest()); err == nil || calls != 1 {
			t.Fatalf("err=%v calls=%d", err, calls)
		}
	}
	client := newWithTransport(Config{Timeout: time.Second, MaxResponseBytes: 8192}, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("incomplete launch reached transport")
		return nil, nil
	}), func() (string, error) { return "request", nil })
	input := executorClientRequest()
	input.Process.WorkingDirectory = ""
	if _, err := client.CreateContainer(context.Background(), "operation", "sandbox", input); err == nil {
		t.Fatal("missing cwd accepted")
	}
}
