package shim

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"mydocker/internal/domain"
	"mydocker/internal/operation"
	"mydocker/internal/ownership"
	"mydocker/internal/walltime"
)

// wallTimeAnchorBindingFixture provides deterministic synthetic clock values
// without observing host namespaces, time or privileged execution state.
func wallTimeAnchorBindingFixture(t *testing.T) WallTimeAnchorBinding {
	t.Helper()
	owner, err := ownership.NewOwnerKey("op-wall-anchor", operation.Target{Kind: "container", ID: "container-wall-anchor"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := walltime.Resolve(1000)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := policy.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	return WallTimeAnchorBinding{Owner: owner, SandboxID: "sandbox-wall-anchor", ContainerID: "container-wall-anchor", AttemptID: "attempt-wall-anchor",
		WrapperEvidenceSHA256: strings.Repeat("a", 64), Policy: policy, PolicySHA256: digest,
		Clock: WallTimeClockIdentity{BootID: "11111111-2222-3333-4444-555555555555", TimeNamespaceDevice: 4, TimeNamespaceInode: 4026531834}}
}

// TestWallTimeAnchorDeadlineAndAuthority rejects overflow, policy weakening,
// cross-boot comparisons and every mismatched execution authority independently.
func TestWallTimeAnchorDeadlineAndAuthority(t *testing.T) {
	binding := wallTimeAnchorBindingFixture(t)
	for _, start := range []int64{0, 1234, math.MaxInt64 - 1000000000} {
		record, err := NewWallTimeAnchorRecord(binding, start)
		if err != nil || record.StartBoottimeNS != start || record.DeadlineBoottimeNS != start+1000000000 || record.ValidateFor(binding) != nil {
			t.Fatalf("deadline %d: %+v %v", start, record, err)
		}
		encoded, _ := json.Marshal(record)
		got, err := DecodeWallTimeAnchor(encoded)
		if err != nil || got != record || got.Clone() != record {
			t.Fatalf("roundtrip: %+v %v", got, err)
		}
	}
	for _, start := range []int64{-1, math.MaxInt64 - 999999999, math.MaxInt64} {
		if got, err := NewWallTimeAnchorRecord(binding, start); err == nil || got != (WallTimeAnchorRecord{}) {
			t.Fatalf("accepted overflow %d", start)
		}
	}
	record, _ := NewWallTimeAnchorRecord(binding, 10)
	for name, change := range map[string]func(*WallTimeAnchorBinding){
		"boot":             func(b *WallTimeAnchorBinding) { b.Clock.BootID = "21111111-2222-3333-4444-555555555555" },
		"namespace device": func(b *WallTimeAnchorBinding) { b.Clock.TimeNamespaceDevice++ },
		"namespace inode":  func(b *WallTimeAnchorBinding) { b.Clock.TimeNamespaceInode++ },
		"sandbox":          func(b *WallTimeAnchorBinding) { b.SandboxID += "-other" },
		"attempt":          func(b *WallTimeAnchorBinding) { b.AttemptID += "-other" },
		"config":           func(b *WallTimeAnchorBinding) { b.WrapperEvidenceSHA256 = strings.Repeat("b", 64) },
		"owner":            func(b *WallTimeAnchorBinding) { b.Owner, _ = ownership.NewOwnerKey("op-wall-other", b.Owner.Target, 1) },
		"policy": func(b *WallTimeAnchorBinding) {
			b.Policy, _ = walltime.Resolve(2000)
			b.PolicySHA256, _ = b.Policy.EvidenceDigest()
		},
	} {
		t.Run(name, func(t *testing.T) {
			other := binding.Clone()
			change(&other)
			if err := record.ValidateFor(other); !errors.Is(err, ErrWallTimeAnchorConflict) {
				t.Fatalf("accepted different authority: %v", err)
			}
		})
	}
	for _, change := range []func(*WallTimeAnchorRecord){
		func(r *WallTimeAnchorRecord) { r.SchemaVersion++ },
		func(r *WallTimeAnchorRecord) { r.DeadlineBoottimeNS++ },
		func(r *WallTimeAnchorRecord) { r.Binding.Policy.Clock = "monotonic" },
		func(r *WallTimeAnchorRecord) { r.Binding.Clock.TimeNamespaceInode = 0 },
		func(r *WallTimeAnchorRecord) { r.Binding.Clock.BootID = "00000000-0000-0000-0000-000000000000" },
	} {
		bad := record
		change(&bad)
		bad.ChecksumSHA256, _ = wallTimeAnchorChecksum(bad)
		if bad.Validate() == nil {
			t.Fatalf("accepted re-signed invalid record %+v", bad)
		}
	}
}

// TestWallTimeAnchorStrictJSON checks every nested member, including explicit
// zero t0, so missing and null values cannot silently acquire Go zero defaults.
func TestWallTimeAnchorStrictJSON(t *testing.T) {
	record, _ := NewWallTimeAnchorRecord(wallTimeAnchorBindingFixture(t), 0)
	payload, _ := json.Marshal(record)
	var root map[string]json.RawMessage
	_ = json.Unmarshal(payload, &root)
	var walk func(map[string]json.RawMessage, func(map[string]json.RawMessage))
	walk = func(fields map[string]json.RawMessage, publish func(map[string]json.RawMessage)) {
		for name, value := range fields {
			for _, null := range []bool{false, true} {
				copy := make(map[string]json.RawMessage, len(fields))
				for k, v := range fields {
					copy[k] = v
				}
				if null {
					copy[name] = json.RawMessage("null")
				} else {
					delete(copy, name)
				}
				publish(copy)
			}
			var nested map[string]json.RawMessage
			if json.Unmarshal(value, &nested) == nil && nested != nil {
				walk(nested, func(changed map[string]json.RawMessage) {
					copy := make(map[string]json.RawMessage, len(fields))
					for k, v := range fields {
						copy[k] = v
					}
					copy[name], _ = json.Marshal(changed)
					publish(copy)
				})
			}
		}
	}
	walk(root, func(changed map[string]json.RawMessage) {
		encoded, _ := json.Marshal(changed)
		if got, err := DecodeWallTimeAnchor(encoded); err == nil || got != (WallTimeAnchorRecord{}) {
			t.Fatalf("accepted incomplete %s", encoded)
		}
	})
	for name, bad := range map[string][]byte{
		"unknown":   append([]byte(`{"extra":1,`), payload[1:]...),
		"duplicate": append([]byte(`{"schema_version":1,`), payload[1:]...),
		"alias":     bytes.Replace(payload, []byte(`"start_boottime_ns"`), []byte(`"Start_Boottime_NS"`), 1),
		"trailing":  append(append([]byte{}, payload...), []byte(" {}")...),
		"partial":   payload[:len(payload)-1],
		"oversize":  bytes.Repeat([]byte(" "), MaxWallTimeAnchorBytes+1),
		"utf8":      append([]byte{0xff}, payload...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeWallTimeAnchor(bad); !errors.Is(err, ErrWallTimeAnchorCorrupt) {
				t.Fatalf("accepted malformed: %v", err)
			}
		})
	}
	// Arbitrary member order and whitespace retain the same complete typed hash.
	reordered, _ := json.MarshalIndent(root, "", "  ")
	if got, err := DecodeWallTimeAnchor(reordered); err != nil || got != record {
		t.Fatalf("reordered: %v", err)
	}
}

// TestWallTimeAnchorRuntimeBinding proves original multi-feature config hashes
// are retained and that stale evidence cannot authorize a changed launch.
func TestWallTimeAnchorRuntimeBinding(t *testing.T) {
	clock := wallTimeAnchorBindingFixture(t).Clock
	for version := 1; version <= 5; version++ {
		base := wallTimeConfigBase(t, version)
		base.WrapperEvidence, _ = RuntimeConfigEvidence(base)
		before, _ := json.Marshal(base)
		binding, err := RuntimeWallTimeAnchorBinding(base, WallTimeClockIdentity{})
		if err != nil || binding != nil {
			t.Fatalf("legacy v%d: %v", version, err)
		}
		after, _ := json.Marshal(base)
		if !bytes.Equal(before, after) {
			t.Fatal("nil policy mutated legacy config")
		}
		if version == 1 {
			continue
		}
		n := int64(1000)
		config, err := BindRuntimeWallTime(base, &n)
		if err != nil {
			t.Fatal(err)
		}
		config.WrapperEvidence, _ = RuntimeConfigEvidence(config)
		binding, err = RuntimeWallTimeAnchorBinding(config, clock)
		if err != nil || binding == nil || binding.WrapperEvidenceSHA256 != config.WrapperEvidence || binding.Policy != *config.EffectiveWallTime {
			t.Fatalf("binding v%d: %+v %v", version, binding, err)
		}
		changed := config
		changed.Process = config.Process.Clone()
		changed.Process.Environment = append(changed.Process.Environment, domain.EnvVar{Name: "WALL_ANCHOR", Value: "changed"})
		if got, err := RuntimeWallTimeAnchorBinding(changed, clock); err == nil || got != nil {
			t.Fatal("stale original config evidence accepted")
		}
		changed.WrapperEvidence, _ = RuntimeConfigEvidence(changed)
		other, err := RuntimeWallTimeAnchorBinding(changed, clock)
		if err != nil {
			t.Fatal(err)
		}
		record, _ := NewWallTimeAnchorRecord(*binding, 5)
		if !errors.Is(record.ValidateFor(*other), ErrWallTimeAnchorConflict) {
			t.Fatal("different fully signed config adopted anchor")
		}
	}
}
