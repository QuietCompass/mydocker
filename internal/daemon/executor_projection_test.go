package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/bundle"
	"mydocker/internal/domain"
	"mydocker/internal/server"
)

// executorProjectionProcess contains complete public launch intent, not catalog
// authority, and uses different UID/GID values to detect accidental rewriting.
func executorProjectionProcess() v1.ProcessSpec {
	return v1.ProcessSpec{Argv: []string{"/bin/executor", "serve"}, WorkingDirectory: "/workspace", Environment: []v1.EnvVar{{Name: "MODE", Value: "requested"}}, Security: &v1.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 200001, GID: 200002}, Executor: &v1.ExecutorSpec{ArtifactID: "approved:executor/v1"}}
}

// TestExecutorAPIProjection copies selection and complete intent in both
// directions without leaking resolved authority or aliasing either caller.
func TestExecutorAPIProjection(t *testing.T) {
	original := executorProjectionProcess()
	stored := processSpecToDomain(original)
	if err := stored.Validate(); err != nil {
		t.Fatal(err)
	}
	projected := projectProcessSpec(stored)
	if !reflect.DeepEqual(original, projected) {
		t.Fatalf("roundtrip changed intent: %#v", projected)
	}
	apiRaw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	domainRaw, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(apiRaw, domainRaw) {
		t.Fatalf("domain/API canonical mismatch: %s != %s", apiRaw, domainRaw)
	}
	original.Executor.ArtifactID = "changed"
	original.Argv[1] = "changed"
	original.Security.UID = 1
	projected.Executor.ArtifactID = "other"
	projected.Environment[0].Value = "changed"
	projected.Security.GID = 1
	if stored.Executor.ArtifactID != "approved:executor/v1" || stored.Argv[1] != "serve" || stored.Environment[0].Value != "requested" || stored.Security.UID != 200001 || stored.Security.GID != 200002 {
		t.Fatal("projection borrowed request or response memory")
	}
	if processSpecToDomain(v1.ProcessSpec{}).Executor != nil || projectProcessSpec(domain.ProcessSpec{}).Executor != nil {
		t.Fatal("legacy nil gained Executor")
	}
}

// TestExecutorAPIServiceAndImageMerge exercises real request conversion and
// image default merging without admitting an artifact or creating a workload.
func TestExecutorAPIServiceAndImageMerge(t *testing.T) {
	coordinator, pair := seededCoordinator(t)
	mutator := &recordingMutator{}
	image := imageForAdapterTest(t, 'a', nil)
	backend := &recordingImageBackend{image: image}
	service, err := newServiceWithImages(mutator, coordinator, NewLogRegistry(), backend)
	if err != nil {
		t.Fatal(err)
	}
	request := v1.CreateContainerRequest{SandboxID: "sandbox-1", ContainerID: "container-e", AttemptID: "attempt-e", ImageDigest: image.Digest(), Process: executorProjectionProcess()}
	_, err = service.CreateContainer(context.Background(), v1.RequestContext{RequestID: "request", OperationID: "operation"}, request)
	assertV1Error(t, err, v1.CodeInternal, false) // The recorder deliberately stops before engine admission.
	if backend.getCalls != 1 || mutator.createContainerCalls != 1 || backend.getSelector.Digest != request.ImageDigest {
		t.Fatal("request did not traverse image validation and mutation adapter")
	}
	captured := mutator.lastCreateContainer.Process
	if !reflect.DeepEqual(projectProcessSpec(captured), request.Process) {
		t.Fatal("service dropped Executor intent")
	}
	merged, _, err := bundle.MergeProcess(bundle.ImageDefaults{Entrypoint: []string{"/bin/image-default"}, Cmd: []string{"default"}, WorkingDirectory: "/image-cwd", Environment: []string{"IMAGE=yes", "MODE=image"}}, captured)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(merged.Argv, captured.Argv) || merged.WorkingDirectory != captured.WorkingDirectory || merged.Executor.ArtifactID != captured.Executor.ArtifactID || !reflect.DeepEqual(merged.Security, captured.Security) {
		t.Fatal("image defaults overrode explicit Executor launch")
	}
	if !reflect.DeepEqual(merged.Environment, []domain.EnvVar{{Name: "IMAGE", Value: "yes"}, {Name: "MODE", Value: "requested"}}) {
		t.Fatalf("unexpected merge %#v", merged.Environment)
	}
	pair.Container.Spec.ImageDigest, pair.Container.Spec.RootFS, pair.Container.Spec.Process = image.Digest(), "", captured.Clone()
	projected, err := projectContainer(pair)
	if err != nil {
		t.Fatal(err)
	}
	if err := projected.Validate(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(projected.Spec.Process, request.Process) {
		t.Fatal("Container response lost immutable request")
	}
	for _, mutate := range []func(*v1.CreateContainerRequest){
		func(r *v1.CreateContainerRequest) { r.Process.Argv = nil },
		func(r *v1.CreateContainerRequest) { r.Process.WorkingDirectory = "" },
		func(r *v1.CreateContainerRequest) { r.Process.Security = nil },
		func(r *v1.CreateContainerRequest) { r.ImageDigest = ""; r.RootFS = "prepared" },
	} {
		bad := request
		bad.Process = executorProjectionProcess()
		mutate(&bad)
		_, err := service.CreateContainer(context.Background(), v1.RequestContext{RequestID: "request", OperationID: "invalid"}, bad)
		assertV1Error(t, err, v1.CodeInvalidArgument, false)
		if backend.getCalls != 1 || mutator.createContainerCalls != 1 {
			t.Fatal("invalid Executor request reached dependencies")
		}
	}
}

// TestExecutorAPIHTTPRejectsPrivateAuthority exercises the actual server JSON
// decoder and Service boundary without opening a socket or admitting a workload.
func TestExecutorAPIHTTPRejectsPrivateAuthority(t *testing.T) {
	coordinator, _ := seededCoordinator(t)
	mutator := &recordingMutator{}
	image := imageForAdapterTest(t, 'a', nil)
	backend := &recordingImageBackend{image: image}
	service, err := newServiceWithImages(mutator, coordinator, NewLogRegistry(), backend)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := server.New(server.Config{SocketPath: "/unused/executor-test.sock"}, service)
	if err != nil {
		t.Fatal(err)
	}
	request := v1.CreateContainerRequest{ContainerID: "container-e", AttemptID: "attempt-e", ImageDigest: image.Digest(), Process: executorProjectionProcess()}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{`null`, `{"artifact_id":"approved","identity_lease_id":"mine"}`, `{"artifact_id":"approved","executable_sha256":"abc"}`, `{"artifact_id":"approved","uid":1}`} {
		body := strings.Replace(string(raw), `{"artifact_id":"approved:executor/v1"}`, member, 1)
		if body == string(raw) {
			t.Fatal("negative fixture did not replace selector")
		}
		httpRequest := httptest.NewRequest(http.MethodPost, v1.BasePath+"/sandboxes/sandbox-1/containers", strings.NewReader(body))
		httpRequest.Header.Set("Content-Type", v1.MediaTypeJSON)
		httpRequest.Header.Set(v1.HeaderRequestID, "request")
		httpRequest.Header.Set(v1.HeaderOperationID, "operation")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httpRequest)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		if backend.getCalls != 0 || mutator.createContainerCalls != 0 {
			t.Fatal("unsafe wire reached dependencies")
		}
	}
}
