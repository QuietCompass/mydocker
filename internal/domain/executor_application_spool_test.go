package domain

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// applicationSpoolTestPolicy is a complete approved value, never a claim that
// an application, filesystem source, or runtime projection has been observed.
func applicationSpoolTestPolicy() *ExecutorApplicationSpoolPolicy {
	return &ExecutorApplicationSpoolPolicy{Profile: ExecutorApplicationSpoolProfile, ConfigSHA256: strings.Repeat("c", 64), EncodedBytes: 1 << 20, MaxCommands: 32, MaxActive: 4, MaxMutations: 64}
}

// TestExecutorApplicationSpoolBindingClonesAndHashes verifies the optional
// independent budget survives exact wire/hash joins and cannot alias an owner.
func TestExecutorApplicationSpoolBindingClonesAndHashes(t *testing.T) {
	process, binding := executorTestLaunch(t)
	legacy, _ := json.Marshal(binding)
	if bytes.Contains(legacy, []byte("application_spool")) {
		t.Fatal("legacy bytes changed")
	}
	binding.ApplicationSpool = applicationSpoolTestPolicy()
	if err := binding.ValidateFor(binding.ImageDigest, process); err != nil {
		t.Fatal(err)
	}
	original, err := binding.EvidenceDigest()
	if err != nil {
		t.Fatal(err)
	}
	clone := binding.Clone()
	clone.ApplicationSpool.EncodedBytes++
	if binding.ApplicationSpool.EncodedBytes != 1<<20 {
		t.Fatal("budget alias")
	}
	changed, err := clone.EvidenceDigest()
	if err != nil || changed == original {
		t.Fatal("budget not in digest", err)
	}
	raw, _ := json.Marshal(binding)
	var loaded ExecutorBinding
	if err := json.Unmarshal(raw, &loaded); err != nil || !reflect.DeepEqual(binding, loaded) {
		t.Fatal("binding restore", err)
	}
	digest, err := loaded.EvidenceDigest()
	if err != nil || digest != original {
		t.Fatal("restored digest differs", err)
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	fields["application_spool"] = json.RawMessage("null")
	raw, _ = json.Marshal(fields)
	if json.Unmarshal(raw, &loaded) == nil {
		t.Fatal("explicit null erased approved policy")
	}
}

// TestExecutorApplicationSpoolRejectsInvalidBudgets covers real reference
// bounds and strict JSON fields, without conflating root-stream quota policy.
func TestExecutorApplicationSpoolRejectsInvalidBudgets(t *testing.T) {
	changes := map[string]func(*ExecutorApplicationSpoolPolicy){
		"profile":         func(p *ExecutorApplicationSpoolPolicy) { p.Profile = "encoded-spool-v1" },
		"digest":          func(p *ExecutorApplicationSpoolPolicy) { p.ConfigSHA256 = strings.Repeat("A", 64) },
		"bytes-low":       func(p *ExecutorApplicationSpoolPolicy) { p.EncodedBytes = 1023 },
		"bytes-high":      func(p *ExecutorApplicationSpoolPolicy) { p.EncodedBytes = 64<<20 + 1 },
		"commands-low":    func(p *ExecutorApplicationSpoolPolicy) { p.MaxCommands = 0 },
		"commands-high":   func(p *ExecutorApplicationSpoolPolicy) { p.MaxCommands = 257 },
		"active-low":      func(p *ExecutorApplicationSpoolPolicy) { p.MaxActive = 0 },
		"active-high":     func(p *ExecutorApplicationSpoolPolicy) { p.MaxActive = 17 },
		"active-commands": func(p *ExecutorApplicationSpoolPolicy) { p.MaxCommands = 1; p.MaxActive = 2 },
		"mutations-low":   func(p *ExecutorApplicationSpoolPolicy) { p.MaxMutations = 3 },
		"mutations-high":  func(p *ExecutorApplicationSpoolPolicy) { p.MaxMutations = 4097 },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			p := applicationSpoolTestPolicy()
			change(p)
			if p.Validate() == nil {
				t.Fatal("invalid policy")
			}
			raw, _ := json.Marshal(p)
			var loaded ExecutorApplicationSpoolPolicy
			if json.Unmarshal(raw, &loaded) == nil {
				t.Fatal("invalid wire")
			}
		})
	}
	for _, p := range []ExecutorApplicationSpoolPolicy{
		{Profile: ExecutorApplicationSpoolProfile, ConfigSHA256: strings.Repeat("d", 64), EncodedBytes: 1024, MaxCommands: 1, MaxActive: 1, MaxMutations: 4},
		{Profile: ExecutorApplicationSpoolProfile, ConfigSHA256: strings.Repeat("d", 64), EncodedBytes: 64 << 20, MaxCommands: 256, MaxActive: 16, MaxMutations: 4096},
		{Profile: ExecutorApplicationSpoolProfile, ConfigSHA256: strings.Repeat("d", 64), EncodedBytes: 1024, MaxCommands: 256, MaxActive: 1, MaxMutations: 4},
	} {
		if err := p.Validate(); err != nil {
			t.Fatal("valid bound rejected", err)
		}
	}
	raw, _ := json.Marshal(applicationSpoolTestPolicy())
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for name := range fields {
		bad := map[string]json.RawMessage{}
		for k, v := range fields {
			if k != name {
				bad[k] = v
			}
		}
		raw, _ := json.Marshal(bad)
		var policy ExecutorApplicationSpoolPolicy
		if json.Unmarshal(raw, &policy) == nil {
			t.Fatal("missing field admitted", name)
		}
	}
	for _, raw := range []string{`null`, `{}`, `{"profile":"executor-application-spool-v1","Profile":"executor-application-spool-v1"}`} {
		var policy ExecutorApplicationSpoolPolicy
		if json.Unmarshal([]byte(raw), &policy) == nil {
			t.Fatal("ambiguous policy", raw)
		}
	}
}
