package v1

import (
	"fmt"
	"strings"
	"testing"

	"mydocker/internal/strictjson"
)

// TestExecutionSecurityWireValidation rejects ambiguous numeric identity and
// policy overrides through the same strict wire boundary used by the server.
func TestExecutionSecurityWireValidation(t *testing.T) {
	tests := map[string]struct {
		security string
		valid    bool
	}{
		"omitted":             {valid: true},
		"null":                {security: "null", valid: true},
		"minimum":             {security: `{"profile":"restricted-v1","uid":1,"gid":1}`, valid: true},
		"maximum":             {security: `{"profile":"restricted-v1","uid":4294967294,"gid":4294967294}`, valid: true},
		"empty":               {security: `{}`},
		"unknown profile":     {security: `{"profile":"restricted-v2","uid":1,"gid":1}`},
		"root uid":            {security: `{"profile":"restricted-v1","uid":0,"gid":1}`},
		"root gid":            {security: `{"profile":"restricted-v1","uid":1,"gid":0}`},
		"uid sentinel":        {security: `{"profile":"restricted-v1","uid":4294967295,"gid":1}`},
		"gid sentinel":        {security: `{"profile":"restricted-v1","uid":1,"gid":4294967295}`},
		"uid overflow":        {security: `{"profile":"restricted-v1","uid":4294967296,"gid":1}`},
		"negative":            {security: `{"profile":"restricted-v1","uid":-1,"gid":1}`},
		"fraction":            {security: `{"profile":"restricted-v1","uid":1.5,"gid":1}`},
		"name":                {security: `{"profile":"restricted-v1","uid":"nobody","gid":1}`},
		"null uid":            {security: `{"profile":"restricted-v1","uid":null,"gid":1}`},
		"missing gid":         {security: `{"profile":"restricted-v1","uid":1}`},
		"duplicate":           {security: `{"profile":"restricted-v1","uid":1,"uid":2,"gid":1}`},
		"case alias":          {security: `{"Profile":"restricted-v1","uid":1,"gid":1}`},
		"groups override":     {security: `{"profile":"restricted-v1","uid":1,"gid":1,"groups":[]}`},
		"capability override": {security: `{"profile":"restricted-v1","uid":1,"gid":1,"capabilities":[]}`},
		"NNP override":        {security: `{"profile":"restricted-v1","uid":1,"gid":1,"no_new_privs":false}`},
		"seccomp override":    {security: `{"profile":"restricted-v1","uid":1,"gid":1,"seccomp":"unconfined"}`},
		"rlimit override":     {security: `{"profile":"restricted-v1","uid":1,"gid":1,"rlimits":{"nofile":2048}}`},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			member := ""
			if test.security != "" {
				member = `,"security":` + test.security
			}
			for _, image := range []bool{false, true} {
				argv := `["/bin/work"]`
				if image {
					argv = "null"
				}
				var process ProcessSpec
				err := strictjson.Decode([]byte(fmt.Sprintf(`{"argv":%s%s}`, argv, member)), &process)
				if err == nil {
					err = process.validate(image)
				}
				if (err == nil) != test.valid {
					t.Fatalf("image=%t validation = %v, want valid %t", image, err, test.valid)
				}
			}
		})
	}
}

// TestContainerResponseSecurityValidation proves normal and image-deferred
// responses preserve legacy nil but cannot advertise an invalid fixed policy.
func TestContainerResponseSecurityValidation(t *testing.T) {
	for _, image := range []bool{false, true} {
		response := validContainerResponse("container-security", "sandbox-security", "attempt-security", "operation-security")
		if image {
			response.Container.Spec.RootFS = ""
			response.Container.Spec.ImageDigest = "sha256:" + strings.Repeat("a", 64)
			response.Container.Spec.Process.Argv = nil
		}
		for _, security := range []*ExecutionSecuritySpec{nil, {Profile: "restricted-v1", UID: 65532, GID: 65532}} {
			response.Container.Spec.Process.Security = security
			if err := response.Validate(); err != nil {
				t.Fatalf("valid response image=%t: %v", image, err)
			}
		}
		response.Container.Spec.Process.Security.UID = 0
		if err := response.Validate(); err == nil {
			t.Fatalf("response image=%t accepted root security", image)
		}
	}
}
