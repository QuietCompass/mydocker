package v1

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"mydocker/internal/strictjson"
)

// executorAPIRequest supplies only public intent, with no resolved binding or
// lease, so request and response tests share the same complete explicit launch.
func executorAPIRequest() CreateContainerRequest {
	return CreateContainerRequest{SandboxID: "sandbox", ContainerID: "container", AttemptID: "attempt", ImageDigest: "sha256:" + strings.Repeat("a", 64), Process: ProcessSpec{
		Argv: []string{"/bin/executor", "--serve"}, WorkingDirectory: "/workspace",
		Environment: []EnvVar{{Name: "MODE", Value: "fixed"}},
		Security:    &ExecutionSecuritySpec{Profile: "restricted-v1", UID: 200001, GID: 200002},
		Executor:    &ExecutorSpec{ArtifactID: "approved:executor/v1"},
	}}
}

// TestExecutorAPIValidation requires explicit OCI launch intent on both request
// and response paths; image defaults and prepared roots cannot grant E authority.
func TestExecutorAPIValidation(t *testing.T) {
	tests := map[string]func(*CreateContainerRequest){
		"missing artifact":       func(r *CreateContainerRequest) { r.Process.Executor.ArtifactID = "" },
		"surrounding whitespace": func(r *CreateContainerRequest) { r.Process.Executor.ArtifactID = " approved" },
		"embedded whitespace":    func(r *CreateContainerRequest) { r.Process.Executor.ArtifactID = "a\u2003b" },
		"control":                func(r *CreateContainerRequest) { r.Process.Executor.ArtifactID = "a\x00b" },
		"oversize":               func(r *CreateContainerRequest) { r.Process.Executor.ArtifactID = strings.Repeat("x", 129) },
		"missing argv":           func(r *CreateContainerRequest) { r.Process.Argv = nil },
		"empty argv":             func(r *CreateContainerRequest) { r.Process.Argv = []string{} },
		"relative executable":    func(r *CreateContainerRequest) { r.Process.Argv[0] = "executor" },
		"unclean executable":     func(r *CreateContainerRequest) { r.Process.Argv[0] = "/bin/../executor" },
		"missing cwd":            func(r *CreateContainerRequest) { r.Process.WorkingDirectory = "" },
		"relative cwd":           func(r *CreateContainerRequest) { r.Process.WorkingDirectory = "workspace" },
		"missing security":       func(r *CreateContainerRequest) { r.Process.Security = nil },
		"other profile":          func(r *CreateContainerRequest) { r.Process.Security.Profile = "unconfined" },
		"root uid":               func(r *CreateContainerRequest) { r.Process.Security.UID = 0 },
		"sentinel gid":           func(r *CreateContainerRequest) { r.Process.Security.GID = ^uint32(0) },
		"prepared root":          func(r *CreateContainerRequest) { r.ImageDigest = ""; r.RootFS = "prepared" },
		"both roots":             func(r *CreateContainerRequest) { r.RootFS = "prepared" },
		"missing image":          func(r *CreateContainerRequest) { r.ImageDigest = "" },
		"bad image":              func(r *CreateContainerRequest) { r.ImageDigest = "latest" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			request := executorAPIRequest()
			mutate(&request)
			if err := request.Validate(); err == nil {
				t.Fatal("invalid Executor request accepted")
			}
			response := validContainerResponse("container", "sandbox", "attempt", "operation")
			response.Container.Spec.Process = request.Process
			response.Container.Spec.RootFS, response.Container.Spec.ImageDigest = request.RootFS, request.ImageDigest
			if err := response.Validate(); err == nil {
				t.Fatal("invalid Executor response accepted")
			}
		})
	}
	for _, id := range []string{"approved:executor/v1", strings.Repeat("x", 128)} {
		request := executorAPIRequest()
		request.Process.Executor.ArtifactID = id
		if err := request.Validate(); err != nil {
			t.Fatal(err)
		}
		response := validContainerResponse("container", "sandbox", "attempt", "operation")
		response.Container.Spec.Process, response.Container.Spec.RootFS, response.Container.Spec.ImageDigest = request.Process, "", request.ImageDigest
		if err := response.Validate(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestExecutorAPIWireRejectsAuthority rejects incomplete selectors, aliases,
// duplicates and private authorization data even under encoding/json callers.
func TestExecutorAPIWireRejectsAuthority(t *testing.T) {
	for name, member := range map[string]string{
		"null": `null`, "empty": `{}`, "null artifact": `{"artifact_id":null}`,
		"number": `{"artifact_id":1}`, "alias": `{"Artifact_ID":"approved"}`,
		"duplicate": `{"artifact_id":"approved","artifact_id":"other"}`,
		"hash":      `{"artifact_id":"approved","executable_sha256":"abc"}`,
		"lease":     `{"artifact_id":"approved","identity_lease_id":"mine"}`,
		"uid":       `{"artifact_id":"approved","uid":1}`,
		"abi":       `{"artifact_id":"approved","abi":"executor-birth-v1"}`,
		"binding":   `{"artifact_id":"approved","binding":{}}`,
	} {
		t.Run(name, func(t *testing.T) {
			for _, decode := range []func([]byte, any) error{json.Unmarshal, strictjson.Decode} {
				var process ProcessSpec
				if err := decode([]byte(`{"argv":["/bin/executor"],"executor":`+member+`}`), &process); err == nil {
					t.Fatal("unsafe selector decoded")
				}
			}
		})
	}
	for _, raw := range []string{
		`{"argv":["/bin/executor"],"Executor":{"artifact_id":"approved"}}`,
		`{"argv":["/bin/executor"],"executor":{"artifact_id":"approved"},"executor":null}`,
		`{"argv":["/bin/executor"],"executor_binding_sha256":"abc"}`,
	} {
		var process ProcessSpec
		if err := json.Unmarshal([]byte(raw), &process); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	request := executorAPIRequest()
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var decoded CreateContainerRequest
	if err := strictjson.Decode(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"executor_binding":{}`, `"identity_lease_id":"mine"`, `"schema_version":8`} {
		bad := append([]byte(`{`+field+`,`), raw[1:]...)
		if err := strictjson.Decode(bad, &decoded); err == nil {
			t.Fatalf("accepted private top field %s", field)
		}
	}
}

// TestExecutorAPILegacyBytes preserves omitted selector bytes and deferred image
// argv, while the old closed Process vocabulary refuses a present new selector.
func TestExecutorAPILegacyBytes(t *testing.T) {
	const old = `{"argv":["/bin/work"],"termination":{}}`
	var process ProcessSpec
	if err := json.Unmarshal([]byte(old), &process); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(process)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, []byte(old)) || process.Executor != nil {
		t.Fatalf("legacy bytes changed: %s", encoded)
	}
	request := executorAPIRequest()
	request.Process = ProcessSpec{}
	if err := request.Validate(); err != nil {
		t.Fatalf("legacy image defaults rejected: %v", err)
	}
	var legacy struct {
		Argv             []string               `json:"argv"`
		Environment      []EnvVar               `json:"environment,omitempty"`
		WorkingDirectory string                 `json:"working_directory,omitempty"`
		Termination      TerminationPolicy      `json:"termination,omitempty"`
		Security         *ExecutionSecuritySpec `json:"security,omitempty"`
	}
	encoded, err = json.Marshal(executorAPIRequest().Process)
	if err != nil {
		t.Fatal(err)
	}
	if err := strictjson.Decode(encoded, &legacy); err == nil {
		t.Fatal("old closed Process vocabulary silently accepted Executor")
	}
}
