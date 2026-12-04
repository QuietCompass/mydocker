package domain

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
)

// ioPolicyFixture supplies four explicit axes with one finite limit; tests
// mutate copies to verify that omission never silently means unlimited.
func ioPolicyFixture() IOPolicy {
	return IOPolicy{Profile: ProfileManagedOCIIOV1,
		ReadBytesPerSecond:  IOScalar{Value: 524288},
		WriteBytesPerSecond: IOScalar{Unlimited: true},
		ReadIOPS:            IOScalar{Unlimited: true}, WriteIOPS: IOScalar{Unlimited: true}}
}

// TestIOPolicyRangesAndDigest verifies kernel sentinel boundaries and that each
// independent axis changes immutable intent without adding runtime identities.
func TestIOPolicyRangesAndDigest(t *testing.T) {
	base := ioPolicyFixture()
	digest, err := base.EvidenceDigest()
	if err != nil || len(digest) != 64 {
		t.Fatal(digest, err)
	}
	for _, mutate := range []func(*IOPolicy){
		func(p *IOPolicy) { p.Profile = "unknown" },
		func(p *IOPolicy) { p.ReadBytesPerSecond.Value = 0 },
		func(p *IOPolicy) { p.ReadBytesPerSecond.Value = math.MaxUint64 },
		func(p *IOPolicy) { p.WriteBytesPerSecond = IOScalar{Value: math.MaxUint64} },
		func(p *IOPolicy) { p.ReadIOPS = IOScalar{Value: math.MaxUint32} },
		func(p *IOPolicy) { p.WriteIOPS = IOScalar{Value: math.MaxUint32 + 1} },
		func(p *IOPolicy) { p.ReadBytesPerSecond.Unlimited = true },
		func(p *IOPolicy) { p.WriteIOPS.Value = 1 },
		func(p *IOPolicy) { p.ReadBytesPerSecond = IOScalar{Unlimited: true} },
	} {
		changed := base
		mutate(&changed)
		if changed.Validate() == nil {
			t.Fatalf("accepted invalid policy: %#v", changed)
		}
		if got, err := changed.EvidenceDigest(); err == nil || got != "" {
			t.Fatal("invalid intent acquired digest", got, err)
		}
	}
	for _, mutate := range []func(*IOPolicy){
		func(p *IOPolicy) { p.ReadBytesPerSecond.Value = math.MaxUint64 - 1 },
		func(p *IOPolicy) { p.WriteBytesPerSecond = IOScalar{Value: 1} },
		func(p *IOPolicy) { p.ReadIOPS = IOScalar{Value: math.MaxUint32 - 1} },
		func(p *IOPolicy) { p.WriteIOPS = IOScalar{Value: 1} },
	} {
		changed := base
		mutate(&changed)
		got, err := changed.EvidenceDigest()
		if err != nil || got == digest {
			t.Fatal("valid independent axis not bound", changed, got, err)
		}
	}
	var absent *IOPolicy
	if absent.Clone() != nil {
		t.Fatal("omission changed")
	}
	copied := base.Clone()
	copied.ReadBytesPerSecond.Value++
	if copied.ReadBytesPerSecond == base.ReadBytesPerSecond {
		t.Fatal("policy pointer aliases")
	}
}

// TestIOPolicyStrictWire requires every scalar member even when false or zero,
// rejects host identities/aliases/nulls, and accepts harmless member reordering.
func TestIOPolicyStrictWire(t *testing.T) {
	want := ioPolicyFixture()
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var decoded IOPolicy
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded != want {
		t.Fatal(decoded, err)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	reordered, _ := json.MarshalIndent(object, "", "  ")
	if err := json.Unmarshal(reordered, &decoded); err != nil || decoded != want {
		t.Fatal("order/space changed semantics", err)
	}
	bad := []string{"null", "{}", string(raw) + " {}",
		strings.Replace(string(raw), `"profile":`, `"Profile":`, 1),
		strings.Replace(string(raw), `"unlimited":false`, `"Unlimited":false`, 1),
		strings.Replace(string(raw), `"value":524288`, `"value":524288,"value":524288`, 1),
		strings.Replace(string(raw), `"value":524288`, `"value":null`, 1),
		strings.Replace(string(raw), `"value":524288`, `"value":-1`, 1),
		strings.Replace(string(raw), `"value":524288`, `"value":1.5`, 1),
		strings.Replace(string(raw), `"value":524288`, `"value":18446744073709551616`, 1),
		strings.Replace(string(raw), `"unlimited":false`, `"unlimited":null`, 1),
		strings.Replace(string(raw), `"unlimited":false`, `"unlimited":"false"`, 1),
		strings.TrimSuffix(string(raw), "}") + `,"device":"8:0"}`,
		strings.TrimSuffix(string(raw), "}") + `,"path":"/host/data"}`,
		"{" + string(bytes.Repeat([]byte(" "), 4097)) + string(raw[1:]),
	}
	for field := range object {
		missing := make(map[string]json.RawMessage)
		for name, value := range object {
			if name != field {
				missing[name] = value
			}
		}
		data, _ := json.Marshal(missing)
		bad = append(bad, string(data))
		missing[field] = json.RawMessage("null")
		data, _ = json.Marshal(missing)
		bad = append(bad, string(data))
	}
	for _, field := range []string{"read_bytes_per_second", "write_bytes_per_second", "read_iops", "write_iops"} {
		for _, member := range []string{"unlimited", "value"} {
			var copy map[string]json.RawMessage
			_ = json.Unmarshal(raw, &copy)
			var scalar map[string]json.RawMessage
			_ = json.Unmarshal(copy[field], &scalar)
			delete(scalar, member)
			copy[field], _ = json.Marshal(scalar)
			data, _ := json.Marshal(copy)
			bad = append(bad, string(data))
		}
	}
	for i, input := range bad {
		decoded = want
		if err := json.Unmarshal([]byte(input), &decoded); err == nil {
			t.Fatalf("accepted malformed case %d: %s", i, input)
		}
		if decoded != want {
			t.Fatalf("failed decode mutated destination: %d", i)
		}
	}
	for _, raw := range []string{`{"io":null}`, `{"IO":null}`, `{"io":{},"io":{}}`} {
		var requested ResourceLimits
		var resolved ResolvedResourceLimits
		if json.Unmarshal([]byte(raw), &requested) == nil || json.Unmarshal([]byte(raw), &resolved) == nil {
			t.Fatal("accepted ambiguous resource IO", raw)
		}
	}
}

// TestIOPolicyResourceWirePreservesOmission checks old JSON bytes and complete
// present-policy round trips for both Sandbox input and immutable Attempt output.
func TestIOPolicyResourceWirePreservesOmission(t *testing.T) {
	raw, _ := json.Marshal(ResourceLimits{})
	if string(raw) != "{}" {
		t.Fatalf("legacy input changed: %s", raw)
	}
	old := ResolvedResourceLimits{CPUUnlimited: true, MemoryUnlimited: true, PidsLimit: 1024}
	raw, _ = json.Marshal(old)
	if string(raw) != `{"cpu_unlimited":true,"cpu_limit_milli":null,"memory_unlimited":true,"memory_limit_bytes":null,"pids_limit":1024}` {
		t.Fatalf("legacy resolved changed: %s", raw)
	}
	policy := ioPolicyFixture()
	requested := ResourceLimits{IO: &policy}
	old.IO = policy.Clone()
	for _, value := range []any{requested, old} {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(raw, []byte(`"io":`)) {
			t.Fatal("policy dropped")
		}
		switch value := value.(type) {
		case ResourceLimits:
			var got ResourceLimits
			if err := json.Unmarshal(raw, &got); err != nil || !reflect.DeepEqual(got, value) {
				t.Fatal(got, err)
			}
		case ResolvedResourceLimits:
			var got ResolvedResourceLimits
			if err := json.Unmarshal(raw, &got); err != nil || !reflect.DeepEqual(got, value) {
				t.Fatal(got, err)
			}
		}
	}
}

// TestIOPolicyResolveAndCloneSeparatesAuthority ensures every stored limit owner
// has an independent copy and scheduling requests never acquire enforcement fields.
func TestIOPolicyResolveAndCloneSeparatesAuthority(t *testing.T) {
	policy := ioPolicyFixture()
	resources := Resources{Limits: ResourceLimits{IO: &policy}}
	resolved, err := ResolveResourceLimits(resources)
	if err != nil || resolved.IO == nil || *resolved.IO != policy {
		t.Fatal(resolved, err)
	}
	copied := resources.Clone()
	attemptCopy := resolved.Clone()
	policy.ReadBytesPerSecond.Value++
	if copied.Limits.IO.ReadBytesPerSecond.Value != 524288 || resolved.IO.ReadBytesPerSecond.Value != 524288 {
		t.Fatal("caller mutates stored policy")
	}
	attemptCopy.IO.ReadBytesPerSecond.Value++
	if resolved.IO.ReadBytesPerSecond.Value != 524288 {
		t.Fatal("Attempt clone aliases original")
	}
	copied.Limits.IO.ReadBytesPerSecond.Value = 0
	if copied.Validate() == nil {
		t.Fatal("invalid Sandbox policy admitted")
	}
	resolved.IO.WriteIOPS = IOScalar{}
	if resolved.Validate() == nil {
		t.Fatal("invalid Attempt policy admitted")
	}
	requests, _ := json.Marshal(resources.Requests)
	if string(requests) != "{}" {
		t.Fatal("IO leaked into scheduling requests", string(requests))
	}
}
