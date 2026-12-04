//go:build linux && amd64

package shim

import (
	"reflect"
	"strings"
	"testing"
)

// TestFixedCommandEnvironmentPinsSecureRuntimeValue keeps E/bootstrap unchanged
// while making the C input a fixed point of Go 1.22's secureEnv transformation.
func TestFixedCommandEnvironmentPinsSecureRuntimeValue(t *testing.T) {
	bootstrap := []string{"GODEBUG=asyncpreemptoff=1", "GOMAXPROCS=1"}
	want := []string{"GODEBUG=asyncpreemptoff=1", "GOMAXPROCS=1", "GOTRACEBACK=none"}
	if !reflect.DeepEqual(workloadBootstrapEnvironment(), bootstrap) || !reflect.DeepEqual(fixedCommandEnvironment(), want) {
		t.Fatal("fixed role environment changed")
	}
	secure := append([]string(nil), fixedCommandEnvironment()...)
	found := false
	for i, value := range secure {
		if strings.HasPrefix(value, "GOTRACEBACK=") {
			secure[i] = "GOTRACEBACK=none"
			found = true
		}
	}
	if !found {
		secure = append(secure, "GOTRACEBACK=none")
	}
	if !reflect.DeepEqual(secure, want) || validateFixedCommandRole(strings.Repeat("a", 64), 65532, secure) != nil {
		t.Fatal(secure)
	}
	escaped := fixedCommandEnvironment()
	escaped[0] = "changed"
	if !reflect.DeepEqual(fixedCommandEnvironment(), want) || !reflect.DeepEqual(workloadBootstrapEnvironment(), bootstrap) {
		t.Fatal("mutable role environments alias")
	}
}

// TestFixedCommandRoleRejectsNoncanonicalInput covers the prior two-item C
// environment, injected values/duplicates/order changes, and distinct failures;
// unexpected environment content must not leak into the reported error.
func TestFixedCommandRoleRejectsNoncanonicalInput(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for _, scenario := range []string{"valid", "digest", "root", "old two entries", "traceback all", "extra secret", "duplicate", "order", "nil"} {
		t.Run(scenario, func(t *testing.T) {
			value := digest
			uid := 65532
			environment := fixedCommandEnvironment()
			switch scenario {
			case "digest":
				value = "not-a-digest"
			case "root":
				uid = 0
			case "old two entries":
				environment = workloadBootstrapEnvironment()
			case "traceback all":
				environment[2] = "GOTRACEBACK=all"
			case "extra secret":
				environment = append(environment, "PRIVATE_TOKEN=do-not-disclose")
			case "duplicate":
				environment = append(environment, environment[2])
			case "order":
				environment[0], environment[1] = environment[1], environment[0]
			case "nil":
				environment = nil
			}
			err := validateFixedCommandRole(value, uid, environment)
			if (err == nil) != (scenario == "valid") {
				t.Fatal(err)
			}
			if err == nil {
				return
			}
			expected := "environment"
			if scenario == "digest" {
				expected = "digest"
			}
			if scenario == "root" {
				expected = "UID"
			}
			if !strings.Contains(err.Error(), expected) || strings.Contains(err.Error(), "PRIVATE_TOKEN") || strings.Contains(err.Error(), "do-not-disclose") {
				t.Fatal(err)
			}
		})
	}
}
