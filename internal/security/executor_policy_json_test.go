//go:build linux && amd64

package security

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// executorJSONFixture returns complete immutable policy bytes without invoking process or kernel operations.
func executorJSONFixture(t *testing.T) (ExecutorFilterPolicy, []byte) {
	t.Helper()
	policy := executorFilterFixture(t)
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	return policy, raw
}

// TestExecutorPolicyJSONAcceptsStructuralIdentity permits object reordering and whitespace while preserving all fixed metadata and instructions.
func TestExecutorPolicyJSONAcceptsStructuralIdentity(t *testing.T) {
	policy, raw := executorJSONFixture(t)
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	pretty, err := json.MarshalIndent(object, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	for _, document := range [][]byte{raw, pretty, append(pretty, '\n')} {
		if err := ValidateExecutorFilterJSON(document, policy); err != nil {
			t.Fatal(err)
		}
	}
}

// TestExecutorPolicyJSONRejectsMissingAndNullFields checks root/filter fields and all instruction members, including required zero-valued jump operands.
func TestExecutorPolicyJSONRejectsMissingAndNullFields(t *testing.T) {
	policy, raw := executorJSONFixture(t)
	paths := [][]string{}
	for _, field := range []string{"schema_version", "profile", "command_profile", "os", "architecture", "executor", "command"} {
		paths = append(paths, []string{field})
	}
	for _, role := range []string{"executor", "command"} {
		for _, field := range []string{"audit_architecture", "flags", "default_action", "instructions", "sha256"} {
			paths = append(paths, []string{role, field})
		}
	}
	for _, path := range paths {
		for _, missing := range []bool{false, true} {
			t.Run(strings.Join(path, ".")+"/missing_"+map[bool]string{false: "false", true: "true"}[missing], func(t *testing.T) {
				replacement := json.RawMessage("null")
				if missing {
					replacement = nil
				}
				if err := ValidateExecutorFilterJSON(editPolicyJSON(t, raw, path, replacement), policy); err == nil {
					t.Fatal("incomplete policy accepted")
				}
			})
		}
	}
	for _, role := range []string{"executor", "command"} {
		for _, field := range []string{"code", "jt", "jf", "k"} {
			for _, missing := range []bool{false, true} {
				t.Run(role+"/instruction_"+field+"/missing_"+map[bool]string{false: "false", true: "true"}[missing], func(t *testing.T) {
					var document map[string]json.RawMessage
					if err := json.Unmarshal(raw, &document); err != nil {
						t.Fatal(err)
					}
					var filter map[string]json.RawMessage
					if err := json.Unmarshal(document[role], &filter); err != nil {
						t.Fatal(err)
					}
					var instructions []json.RawMessage
					if err := json.Unmarshal(filter["instructions"], &instructions); err != nil {
						t.Fatal(err)
					}
					replacement := json.RawMessage("null")
					if missing {
						replacement = nil
					}
					instructions[0] = editPolicyJSON(t, instructions[0], []string{field}, replacement)
					encoded, err := json.Marshal(instructions)
					if err != nil {
						t.Fatal(err)
					}
					if err := ValidateExecutorFilterJSON(editPolicyJSON(t, raw, []string{role, "instructions"}, encoded), policy); err == nil {
						t.Fatal("incomplete instruction accepted")
					}
				})
			}
		}
	}
}

// TestExecutorPolicyJSONRejectsAmbiguityAndOversize independently rejects duplicate/unknown/aliased fields, lossy bytes, bad scalar encodings and framing bypasses.
func TestExecutorPolicyJSONRejectsAmbiguityAndOversize(t *testing.T) {
	policy, raw := executorJSONFixture(t)
	cases := map[string][]byte{
		"null": []byte("null"), "empty": nil,
		"trailing":              append(append([]byte(nil), raw...), []byte(` {}`)...),
		"duplicate root":        bytes.Replace(raw, []byte(`"schema_version":1`), []byte(`"schema_version":1,"schema_version":1`), 1),
		"duplicate filter":      bytes.Replace(raw, []byte(`"flags":1`), []byte(`"flags":1,"flags":1`), 1),
		"duplicate instruction": bytes.Replace(raw, []byte(`"jt":0`), []byte(`"jt":0,"jt":0`), 1),
		"escaped duplicate":     bytes.Replace(raw, []byte(`"jt":0`), []byte(`"jt":0,"j\u0074":0`), 1),
		"root alias":            bytes.Replace(raw, []byte(`"executor"`), []byte(`"Executor"`), 1),
		"filter alias":          bytes.Replace(raw, []byte(`"flags"`), []byte(`"Flags"`), 1),
		"instruction alias":     bytes.Replace(raw, []byte(`"jt"`), []byte(`"JT"`), 1),
		"unknown root":          append([]byte(`{"unknown":0,`), raw[1:]...),
		"unknown instruction":   bytes.Replace(raw, []byte(`"jt":0`), []byte(`"jt":0,"unknown":0`), 1),
		"wrong zero type":       bytes.Replace(raw, []byte(`"jt":0`), []byte(`"jt":"0"`), 1),
		"negative zero":         bytes.Replace(raw, []byte(`"jt":0`), []byte(`"jt":-0`), 1),
		"exponent":              bytes.Replace(raw, []byte(`"flags":1`), []byte(`"flags":1e0`), 1),
		"overflow":              bytes.Replace(raw, []byte(`"jt":0`), []byte(`"jt":256`), 1),
		"bad utf8":              []byte{'"', 0xff, '"'},
		"oversized":             bytes.Repeat([]byte(" "), maximumPolicyJSONBytes+1),
	}
	for name, document := range cases {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(document, raw) {
				t.Fatal("mutation did not alter policy")
			}
			if err := ValidateExecutorFilterJSON(document, policy); err == nil {
				t.Fatal("ambiguous policy accepted")
			}
		})
	}
}

// TestExecutorPolicyJSONCannotSelfAuthorizeTampering verifies that matching rehashed caller evidence cannot redefine fixed E or C programs.
func TestExecutorPolicyJSONCannotSelfAuthorizeTampering(t *testing.T) {
	policy, original := executorJSONFixture(t)
	for _, role := range []string{"executor", "command"} {
		t.Run(role, func(t *testing.T) {
			forged := policy.Clone()
			filter := &forged.Executor
			if role == "command" {
				filter = &forged.Command
			}
			filter.Instructions[0].K++
			filter.SHA256 = instructionDigest(filter.Instructions)
			raw, err := json.Marshal(forged)
			if err != nil {
				t.Fatal(err)
			}
			for _, pair := range []struct {
				document []byte
				expected ExecutorFilterPolicy
			}{{raw, policy}, {original, forged}, {raw, forged}} {
				if err := ValidateExecutorFilterJSON(pair.document, pair.expected); err == nil {
					t.Fatal("tampering authorized serialized evidence")
				}
			}
		})
	}
}
