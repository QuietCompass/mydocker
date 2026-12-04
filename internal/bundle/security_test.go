//go:build linux

package bundle

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"mydocker/internal/domain"
)

// TestLegacyBundleChecksumRemainsExact freezes the original v1 serialization
// independently of the current struct, including nil security's field absence.
func TestLegacyBundleChecksumRemainsExact(t *testing.T) {
	const original = `{"schema_version":1,"owner":{"attempt_id":"legacy-attempt"},"image_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","chain_id":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","rootfs":{"snapshot_key":"legacy-snapshot","managed_root":"/var/lib/mydocker/mounts","path":"/var/lib/mydocker/mounts/legacy/rootfs","evidence_sha256":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},"process":{"argv":["/bin/sleep","30"],"working_directory":"/","termination":{}},"limits":{"cpu_unlimited":true,"cpu_limit_milli":null,"memory_unlimited":true,"memory_limit_bytes":null,"pids_limit":64},"namespaces":{"sandbox_uts":"uts","sandbox_ipc":"ipc","sandbox_network":"net","attempt_pid":"pid","attempt_mount":"mnt"},"cgroup_id":"cgroup","checksum_sha256":""}`
	const checksum = "sha256:5abde28a48224a95d19dfe69ff61cae67d368e46d5f788fb3ddff3d687759a52"
	var value Bundle
	if err := json.Unmarshal([]byte(original), &value); err != nil {
		t.Fatal(err)
	}
	if got := mustJSON(t, value); got != original {
		t.Fatalf("legacy serialization changed: %s", got)
	}
	if got, err := bundleChecksum(value); err != nil || got != checksum {
		t.Fatalf("legacy checksum = %q, %v", got, err)
	}
	value.ChecksumSHA256 = checksum
	decoded, err := decodeBundlePayload([]byte(mustJSON(t, value)))
	if err != nil || decoded.Process.Security != nil || decoded.EffectiveSecurity != nil {
		t.Fatalf("legacy decode = %#v, %v", decoded, err)
	}
}

// restrictedBundleInput turns the existing unprivileged fixture into an
// explicit numeric profile request without changing image or rootfs authority.
func restrictedBundleInput(input Input) Input {
	input.Image.User = ""
	input.Process = input.Process.Clone()
	input.Process.Security = &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1000}
	return input
}

// TestRestrictedBundleBuildReplayRecoveryAndRemoval proves effective policy
// and digest persistence, pointer isolation, exact replay, reopen, and cleanup.
func TestRestrictedBundleBuildReplayRecoveryAndRemoval(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	input = restrictedBundleInput(input)
	result, err := builder.Build(context.Background(), input)
	if err != nil || result.Reused {
		t.Fatalf("restricted Build = %#v, %v", result, err)
	}
	if result.Bundle.SchemaVersion != RestrictedSchemaVersion || result.Bundle.EffectiveSecurity == nil {
		t.Fatalf("restricted bundle missing versioned policy: %#v", result.Bundle)
	}
	if err := result.Bundle.EffectiveSecurity.ValidateFor(*input.Process.Security); err != nil {
		t.Fatal(err)
	}
	digest, err := result.Bundle.EffectiveSecurity.EvidenceDigest()
	if err != nil || result.Bundle.SecurityPolicySHA256 != digest || len(digest) != 64 {
		t.Fatalf("policy digest = %q, %v", digest, err)
	}
	result.Bundle.Process.Security.UID = 2000
	result.Bundle.EffectiveSecurity.Capabilities.Effective = 1
	if input.Process.Security.UID != 1000 {
		t.Fatal("returned process security aliases input")
	}
	if err := builder.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewBuilder(builder.root)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	report, err := reopened.Recover(context.Background())
	if err != nil || report.ValidatedBundles != 1 {
		t.Fatalf("Recover = %#v, %v", report, err)
	}
	replay, err := reopened.Build(context.Background(), input)
	if err != nil || !replay.Reused || replay.Bundle.Process.Security.UID != 1000 || replay.Bundle.EffectiveSecurity.Capabilities.Effective != 0 {
		t.Fatalf("reopened replay = %#v, %v", replay, err)
	}
	changed := restrictedBundleInput(input)
	changed.Process.Security.UID++
	if _, err := reopened.Build(context.Background(), changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed security replay = %v", err)
	}
	for repeat := 0; repeat < 2; repeat++ {
		if err := reopened.Remove(context.Background(), input.AttemptID, RuntimeUsePrecondition{NotInUse: true, EvidenceSHA256: replay.Bundle.ChecksumSHA256}); err != nil {
			t.Fatalf("restricted remove %d: %v", repeat, err)
		}
	}
	if _, err := reopened.Get(context.Background(), input.AttemptID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removed restricted bundle = %v", err)
	}
}

// TestRestrictedBundleRejectsResignedPolicyDrift verifies a valid outer
// checksum cannot grant changed capabilities, identity, or weaker policy.
func TestRestrictedBundleRejectsResignedPolicyDrift(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	result, err := builder.Build(context.Background(), restrictedBundleInput(input))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*Bundle)
	}{
		{"missing effective policy", func(value *Bundle) { value.EffectiveSecurity = nil }},
		{"changed effective capabilities", func(value *Bundle) { value.EffectiveSecurity.Capabilities.Permitted = 1 }},
		{"removed no-new-privileges", func(value *Bundle) { value.EffectiveSecurity.NoNewPrivileges = false }},
		{"supplementary group", func(value *Bundle) { value.EffectiveSecurity.SupplementaryGroups = []uint32{1} }},
		{"request identity drift", func(value *Bundle) { value.Process.Security.UID++ }},
		{"missing request", func(value *Bundle) { value.Process.Security = nil }},
		{"policy digest drift", func(value *Bundle) { value.SecurityPolicySHA256 = strings.Repeat("a", 64) }},
		{"downgrade version", func(value *Bundle) { value.SchemaVersion = SchemaVersion }},
		{"unknown version", func(value *Bundle) { value.SchemaVersion = 99 }},
		{"image user reinterpretation", func(value *Bundle) { value.User = "1000:1000" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			value := cloneBundle(result.Bundle)
			test.mutate(&value)
			value.ChecksumSHA256, err = bundleChecksum(value)
			if err != nil {
				t.Fatal(err)
			}
			if err := value.Validate(); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("resigned drift validation = %v", err)
			}
		})
	}
}

// TestLegacyBundleRejectsNewWireVocabulary proves even explicit null cannot
// cross a v1 boundary, and corrupt publications remain undeletable on recovery.
func TestLegacyBundleRejectsNewWireVocabulary(t *testing.T) {
	for _, test := range []struct {
		name    string
		field   string
		process bool
		value   json.RawMessage
	}{
		{"process null", "security", true, json.RawMessage("null")},
		{"process object", "security", true, json.RawMessage(`{"profile":"restricted-v1","uid":1000,"gid":1000}`)},
		{"policy null", "effective_security", false, json.RawMessage("null")},
		{"digest null", "security_policy_sha256", false, json.RawMessage("null")},
		{"digest empty", "security_policy_sha256", false, json.RawMessage(`""`)},
		{"case alias", "Security", true, json.RawMessage("null")},
	} {
		t.Run(test.name, func(t *testing.T) {
			builder, input := newTestBuilderAndInput(t)
			result, err := builder.Build(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			var raw map[string]json.RawMessage
			if err := json.Unmarshal([]byte(mustJSON(t, result.Bundle)), &raw); err != nil {
				t.Fatal(err)
			}
			if test.process {
				var process map[string]json.RawMessage
				if err := json.Unmarshal(raw["process"], &process); err != nil {
					t.Fatal(err)
				}
				process[test.field] = test.value
				raw["process"] = json.RawMessage(mustJSON(t, process))
			} else {
				raw[test.field] = test.value
			}
			path := filepath.Join(builder.root, publishedDirectoryName, attemptKey(input.AttemptID), bundleFileName)
			mustWrite(t, path, []byte(mustJSON(t, raw)), 0o600)
			if _, err := builder.Get(context.Background(), input.AttemptID); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Get accepted forbidden v1 field: %v", err)
			}
			if _, err := builder.Recover(context.Background()); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Recover accepted forbidden v1 field: %v", err)
			}
			if err := builder.Remove(context.Background(), input.AttemptID, RuntimeUsePrecondition{NotInUse: true, EvidenceSHA256: testRemoveProof}); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Remove accepted forbidden v1 field: %v", err)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("corrupt evidence was removed: %v", err)
			}
		})
	}
}

// TestRestrictedBundleRequiresCompletePolicyWireFields verifies omitting a
// zero capability field cannot pass through decoding defaults and checksum reuse.
func TestRestrictedBundleRequiresCompletePolicyWireFields(t *testing.T) {
	builder, input := newTestBuilderAndInput(t)
	result, err := builder.Build(context.Background(), restrictedBundleInput(input))
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(mustJSON(t, result.Bundle)), &raw); err != nil {
		t.Fatal(err)
	}
	var policy map[string]json.RawMessage
	if err := json.Unmarshal(raw["effective_security"], &policy); err != nil {
		t.Fatal(err)
	}
	var capabilities map[string]json.RawMessage
	if err := json.Unmarshal(policy["capabilities"], &capabilities); err != nil {
		t.Fatal(err)
	}
	delete(capabilities, "permitted")
	policy["capabilities"] = json.RawMessage(mustJSON(t, capabilities))
	raw["effective_security"] = json.RawMessage(mustJSON(t, policy))
	if _, err := decodeBundlePayload([]byte(mustJSON(t, raw))); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("incomplete policy accepted: %v", err)
	}
}

// TestMergeProcessClonesExplicitSecurity verifies image defaults cannot
// override or share the caller's numeric execution policy during process merge.
func TestMergeProcessClonesExplicitSecurity(t *testing.T) {
	request := domain.ProcessSpec{Security: &domain.ExecutionSecuritySpec{Profile: "restricted-v1", UID: 1000, GID: 1000}}
	merged, _, err := MergeProcess(ImageDefaults{Entrypoint: []string{"/bin/sleep"}, Cmd: []string{"1"}}, request)
	if err != nil || !reflect.DeepEqual(merged.Security, request.Security) || merged.Security == request.Security {
		t.Fatalf("security merge = %#v, %v", merged, err)
	}
	merged.Security.UID++
	if request.Security.UID != 1000 {
		t.Fatal("merged security aliases request")
	}
}
