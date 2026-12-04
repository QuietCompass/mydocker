package shim

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
)

// editRuntimePolicyField modifies serialized effective policy members without
// converting missing or null values into typed zero fields before loading.
func editRuntimePolicyField(t *testing.T, payload []byte, path []string, replacement json.RawMessage) []byte {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	if len(path) > 1 {
		fields[path[0]] = editRuntimePolicyField(t, fields[path[0]], path[1:], replacement)
	} else if replacement == nil {
		delete(fields, path[0])
	} else {
		fields[path[0]] = replacement
	}
	result, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// securityConfigFixture constructs a valid legacy init config whose only
// changing fields in security tests are the versioned execution policy inputs.
func securityConfigFixture(t *testing.T) RuntimeConfig {
	t.Helper()
	directory := privateTempDir(t)
	spec := testInitSpec(t, "op-security", "container-security", "attempt-security")
	return RuntimeConfig{
		SchemaVersion: SchemaVersion, Mode: ModeInit, Owner: spec.Owner,
		SandboxID: spec.SandboxID, ContainerID: spec.ContainerID, AttemptID: spec.AttemptID,
		WrapperEvidence: spec.WrapperEvidence, ControlSocket: filepath.Join(directory, "control.sock"),
		TerminalPath: filepath.Join(directory, "terminal.json"), LogPath: filepath.Join(directory, "workload.log"),
		Process: spec.Process,
	}
}

// TestRuntimeSecurityBindingPreservesLegacyAndRejectsPolicySubstitution checks
// v1 byte/digest compatibility and rejects tampering with realized v2 policy.
func TestRuntimeSecurityBindingPreservesLegacyAndRejectsPolicySubstitution(t *testing.T) {
	legacy := securityConfigFixture(t)
	before, err := RuntimeConfigEvidence(legacy)
	if err != nil {
		t.Fatal(err)
	}
	boundLegacy, err := BindRuntimeSecurity(legacy)
	if err != nil || !reflect.DeepEqual(boundLegacy, legacy) {
		t.Fatalf("legacy binding = %+v, %v", boundLegacy, err)
	}
	after, err := RuntimeConfigEvidence(boundLegacy)
	if err != nil || before != after {
		t.Fatalf("legacy evidence changed: %s -> %s, %v", before, after, err)
	}
	legacy.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
	restricted, err := BindRuntimeSecurity(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := restricted.Validate(); err != nil {
		t.Fatal(err)
	}
	if restricted.SchemaVersion != RestrictedRuntimeConfigVersion || restricted.EffectiveSecurity == nil {
		t.Fatal("restricted intent did not select the policy-bound version")
	}
	legacy.Process.Security.UID = 1
	if restricted.Process.Security.UID != 65532 {
		t.Fatal("bound process aliases its caller's security pointer")
	}
	if _, err := BindRuntimeSecurity(restricted); err == nil {
		t.Fatal("already bound policy could be overwritten")
	}
	mutations := map[string]func(*RuntimeConfig){
		"legacy_version": func(config *RuntimeConfig) { config.SchemaVersion = SchemaVersion },
		"missing_policy": func(config *RuntimeConfig) { config.EffectiveSecurity = nil },
		"missing_digest": func(config *RuntimeConfig) { config.SecurityPolicySHA256 = "" },
		"wrong_digest":   func(config *RuntimeConfig) { config.SecurityPolicySHA256 = strings.Repeat("a", 64) },
		"changed_uid":    func(config *RuntimeConfig) { config.Process.Security.UID++ },
		"changed_limit":  func(config *RuntimeConfig) { config.EffectiveSecurity.Rlimits[0].Hard++ },
		"changed_filter": func(config *RuntimeConfig) { config.EffectiveSecurity.Seccomp.Instructions[0].K++ },
		"keeper":         func(config *RuntimeConfig) { config.Mode = ModeKeeper },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			config := restricted
			config.Process = restricted.Process.Clone()
			policy := restricted.EffectiveSecurity.Clone()
			config.EffectiveSecurity = &policy
			mutate(&config)
			if err := config.Validate(); err == nil {
				t.Fatal("changed effective policy was accepted")
			}
		})
	}
}

// TestLegacyRuntimeConfigRejectsSecurityVocabulary checks raw null/object
// fields cannot acquire security semantics under a historical config version.
func TestLegacyRuntimeConfigRejectsSecurityVocabulary(t *testing.T) {
	for _, field := range []string{"security", "effective_security", "security_policy_sha256"} {
		for _, value := range []string{"null", "{}", `""`} {
			t.Run(field+"/"+value, func(t *testing.T) {
				config := securityConfigFixture(t)
				encoded, err := json.Marshal(config)
				if err != nil {
					t.Fatal(err)
				}
				var document map[string]json.RawMessage
				if err := json.Unmarshal(encoded, &document); err != nil {
					t.Fatal(err)
				}
				if field == "security" {
					var process map[string]json.RawMessage
					if err := json.Unmarshal(document["process"], &process); err != nil {
						t.Fatal(err)
					}
					process[field] = json.RawMessage(value)
					document["process"], err = json.Marshal(process)
				} else {
					document[field] = json.RawMessage(value)
				}
				if err != nil {
					t.Fatal(err)
				}
				payload, err := json.Marshal(document)
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(filepath.Dir(config.ControlSocket), "shim.json")
				if err := os.WriteFile(path, payload, 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err := LoadRuntimeConfig(path); err == nil {
					t.Fatal("v1 config accepted security vocabulary")
				}
			})
		}
	}
}

// TestLegacyChildRunnerRejectsExplicitSecurity proves an unfinished or
// miswired restricted path cannot silently execute through the old runner.
func TestLegacyChildRunnerRejectsExplicitSecurity(t *testing.T) {
	process := domain.ProcessSpec{
		Argv:     []string{"/bin/true"},
		Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532},
	}
	if _, err := (OSChildRunner{}).Start(process, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "restricted bootstrap runner") {
		t.Fatalf("legacy runner security rejection = %v", err)
	}
}

// TestRuntimeConfigV2RequiresCompletePolicyDocument verifies the real private
// config loader enforces every policy field, including zero-valued capability
// members that would otherwise preserve the original digest after decoding.
func TestRuntimeConfigV2RequiresCompletePolicyDocument(t *testing.T) {
	config := securityConfigFixture(t)
	config.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532}
	bound, err := BindRuntimeSecurity(config)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(bound)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(config.ControlSocket), "shim.json")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRuntimeConfig(path)
	if err != nil || !reflect.DeepEqual(loaded, bound) {
		t.Fatalf("valid restricted config = %#v, %v", loaded, err)
	}
	for _, member := range [][]string{{"effective_security"}, {"effective_security", "capabilities", "permitted"},
		{"effective_security", "seccomp", "flags"}, {"effective_security", "supplementary_groups"}} {
		for _, replacement := range []json.RawMessage{nil, json.RawMessage("null")} {
			name := strings.Join(member, ".") + "/missing"
			if replacement != nil {
				name = strings.Join(member, ".") + "/null"
			}
			t.Run(name, func(t *testing.T) {
				document := editRuntimePolicyField(t, payload, member, replacement)
				if err := os.WriteFile(path, document, 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err := LoadRuntimeConfig(path); err == nil {
					t.Fatal("incomplete runtime policy accepted")
				}
			})
		}
	}
	for name, document := range map[string][]byte{
		"duplicate nested": bytes.Replace(payload, []byte(`"permitted":0`), []byte(`"permitted":0,"permitted":0`), 1),
		"trailing object":  append(append([]byte(nil), payload...), []byte(` {}`)...),
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, document, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadRuntimeConfig(path); err == nil {
				t.Fatal("ambiguous runtime policy accepted")
			}
		})
	}
}
