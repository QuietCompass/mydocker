//go:build linux && amd64

package security

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"mydocker/internal/domain"
)

// jsonPolicyFixture provides immutable fixed policy bytes without applying
// any Linux restriction or reading a workload process.
func jsonPolicyFixture(t *testing.T) (Policy, []byte) {
	t.Helper()
	policy, err := Resolve(domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	return policy, payload
}

// editPolicyJSON changes one raw nested object member while preserving valid
// JSON framing, enabling missing/null tests that typed structs cannot express.
func editPolicyJSON(t *testing.T, payload []byte, path []string, replacement json.RawMessage) []byte {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	if len(path) > 1 {
		fields[path[0]] = editPolicyJSON(t, fields[path[0]], path[1:], replacement)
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

// TestValidatePolicyJSONAcceptsCompleteReorderedDocument verifies policy bytes
// are structural evidence, independent of object ordering and whitespace.
func TestValidatePolicyJSONAcceptsCompleteReorderedDocument(t *testing.T) {
	policy, payload := jsonPolicyFixture(t)
	var reordered map[string]json.RawMessage
	if err := json.Unmarshal(payload, &reordered); err != nil {
		t.Fatal(err)
	}
	pretty, err := json.MarshalIndent(reordered, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	for _, document := range [][]byte{payload, pretty, append(pretty, '\n')} {
		if err := ValidatePolicyJSON(document, policy); err != nil {
			t.Fatalf("complete policy JSON rejected: %v", err)
		}
	}
}

// TestValidatePolicyJSONRejectsMissingAndNullValues checks every relevant zero
// field level, so decoding defaults cannot create completeness or authority.
func TestValidatePolicyJSONRejectsMissingAndNullValues(t *testing.T) {
	policy, payload := jsonPolicyFixture(t)
	for _, path := range [][]string{{"capabilities"}, {"capabilities", "permitted"},
		{"supplementary_groups"}, {"seccomp", "flags"}, {"seccomp", "default_action"}} {
		for _, replacement := range []json.RawMessage{nil, json.RawMessage("null")} {
			name := strings.Join(path, ".") + "/missing"
			if replacement != nil {
				name = strings.Join(path, ".") + "/null"
			}
			t.Run(name, func(t *testing.T) {
				if err := ValidatePolicyJSON(editPolicyJSON(t, payload, path, replacement), policy); err == nil {
					t.Fatal("incomplete policy accepted")
				}
			})
		}
	}
	if err := ValidatePolicyJSON([]byte("null"), policy); err == nil {
		t.Fatal("null policy accepted")
	}
}

// TestValidatePolicyJSONRejectsAmbiguousUntrustedInput proves the exported
// function performs its own strict decoding instead of relying on callers.
func TestValidatePolicyJSONRejectsAmbiguousUntrustedInput(t *testing.T) {
	policy, payload := jsonPolicyFixture(t)
	cases := map[string][]byte{
		"trailing object":  append(append([]byte(nil), payload...), []byte(` {}`)...),
		"duplicate root":   bytes.Replace(payload, []byte(`"uid":65532`), []byte(`"uid":65532,"uid":65532`), 1),
		"duplicate nested": bytes.Replace(payload, []byte(`"permitted":0`), []byte(`"permitted":0,"permitted":0`), 1),
		"case alias":       bytes.Replace(payload, []byte(`"uid"`), []byte(`"UID"`), 1),
		"unknown field":    append([]byte(`{"extra":0,`), payload[1:]...),
		"invalid UTF8":     []byte{'"', 0xff, '"'},
		"empty":            nil,
		"oversized":        bytes.Repeat([]byte(" "), maximumPolicyJSONBytes+1),
	}
	for name, document := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidatePolicyJSON(document, policy); err == nil {
				t.Fatal("ambiguous policy JSON accepted")
			}
		})
	}
}

// TestValidatePolicyJSONBindsValidatedExpectedPolicy verifies a caller cannot
// authorize an altered filter by supplying the same malicious typed policy.
func TestValidatePolicyJSONBindsValidatedExpectedPolicy(t *testing.T) {
	policy, payload := jsonPolicyFixture(t)
	other := policy.Clone()
	other.UID++
	if err := ValidatePolicyJSON(payload, other); err == nil {
		t.Fatal("policy bytes bound to a different numeric identity")
	}
	policy.Capabilities.Permitted = 1
	forged, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidatePolicyJSON(forged, policy); err == nil {
		t.Fatal("caller-supplied altered policy authorized its own bytes")
	}
}
