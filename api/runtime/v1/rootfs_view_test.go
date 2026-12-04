package v1

import (
	"encoding/json"
	"strings"
	"testing"

	"mydocker/internal/strictjson"
)

// TestRootfsViewWireAndCombinationValidation admits only the fixed image-backed restricted view and preserves omitted/null legacy requests.
func TestRootfsViewWireAndCombinationValidation(t *testing.T) {
	for name, fixture := range map[string]struct {
		view  string
		valid bool
	}{
		"omitted": {"", true}, "null": {"null", true}, "fixed": {`{"profile":"private-devpts-v1"}`, true},
		"empty": {`{}`, false}, "unknown": {`{"profile":"private-devpts-v2"}`, false}, "null profile": {`{"profile":null}`, false},
		"options": {`{"profile":"private-devpts-v1","max":100}`, false}, "alias": {`{"Profile":"private-devpts-v1"}`, false}, "duplicate": {`{"profile":"private-devpts-v1","profile":"private-devpts-v1"}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			member := ""
			if fixture.view != "" {
				member = `,"rootfs_view":` + fixture.view
			}
			wire := `{"container_id":"container","attempt_id":"attempt","image_digest":"sha256:` + strings.Repeat("a", 64) + `","process":{"security":{"profile":"restricted-v1","uid":1,"gid":2}}` + member + `}`
			var request CreateContainerRequest
			err := strictjson.Decode([]byte(wire), &request)
			if err == nil {
				err = request.Validate()
			}
			if (err == nil) != fixture.valid {
				t.Fatalf("validation=%v want valid=%t", err, fixture.valid)
			}
		})
	}
	for _, image := range []bool{false, true} {
		for _, restricted := range []bool{false, true} {
			request := CreateContainerRequest{ContainerID: "container", AttemptID: "attempt", RootFS: "prepared", Process: ProcessSpec{Argv: []string{"/bin/work"}}, RootfsView: &AttemptRootfsViewSpec{Profile: "private-devpts-v1"}}
			if image {
				request.RootFS = ""
				request.ImageDigest = "sha256:" + strings.Repeat("a", 64)
			}
			if restricted {
				request.Process.Security = &ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1, GID: 2}
			}
			if err := request.Validate(); (err == nil) != (image && restricted) {
				t.Fatalf("image=%t restricted=%t err=%v", image, restricted, err)
			}
			response := validContainerResponse("container", "sandbox", "attempt", "operation")
			response.Container.Spec.Process = request.Process
			response.Container.Spec.ImageDigest = request.ImageDigest
			response.Container.Spec.RootFS = request.RootFS
			response.Container.Spec.RootfsView = request.RootfsView
			if err := response.Validate(); (err == nil) != (image && restricted) {
				t.Fatalf("response image=%t restricted=%t err=%v", image, restricted, err)
			}
			request.RootfsView = nil
			if err := request.Validate(); err != nil {
				t.Fatalf("legacy nil=%v", err)
			}
			encoded, err := json.Marshal(request)
			if err != nil || strings.Contains(string(encoded), "rootfs_view") {
				t.Fatalf("legacy wire=%s %v", encoded, err)
			}
		}
	}
}
