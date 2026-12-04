package domain

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// executorTestLaunch supplies an explicit administrator-style E launch so tests
// can distinguish artifact selection from complete resolved launch authority.
func executorTestLaunch(t *testing.T) (ProcessSpec, ExecutorBinding) {
	t.Helper()
	process := ProcessSpec{
		Argv:             []string{"/usr/local/bin/executor", "serve"},
		Environment:      []EnvVar{{Name: "LANG", Value: "C"}},
		WorkingDirectory: "/workspace",
		Security:         &ExecutionSecuritySpec{Profile: "restricted-v1", UID: 65532, GID: 65532},
		Executor:         &ExecutorSpec{ArtifactID: "approved-executor"},
	}
	digest, err := ExecutorProcessDigest(process)
	if err != nil {
		t.Fatal(err)
	}
	binding := ExecutorBinding{
		Version: ExecutorBindingVersion, ArtifactID: process.Executor.ArtifactID,
		ImageDigest:    "sha256:" + strings.Repeat("1", 64),
		ExecutablePath: process.Argv[0], ExecutableSHA256: strings.Repeat("2", 64),
		ProcessSHA256: digest, ABI: ExecutorABI, FilterFamily: ExecutorFilterFamily,
		UID: 65532, GID: 65532, IdentityLeaseID: "sandbox-lease-1",
	}
	return process, binding
}

// TestExecutorBindingRejectsChangedLaunch checks that approving one executable
// cannot authorize a changed loader environment, arguments, cwd or stop policy.
func TestExecutorBindingRejectsChangedLaunch(t *testing.T) {
	process, binding := executorTestLaunch(t)
	if err := binding.ValidateFor(binding.ImageDigest, process); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*ProcessSpec){
		"loader_environment": func(p *ProcessSpec) {
			p.Environment = append(p.Environment, EnvVar{Name: "LD_PRELOAD", Value: "/workspace/evil.so"})
		},
		"application_mode": func(p *ProcessSpec) { p.Argv[1] = "execute" },
		"cwd":              func(p *ProcessSpec) { p.WorkingDirectory = "/tmp" },
		"termination": func(p *ProcessSpec) {
			p.Termination = TerminationPolicy{Signal: "TERM", GracePeriod: time.Second, EscalationSignal: "KILL"}
		},
		"identity":         func(p *ProcessSpec) { p.Security.UID++ },
		"selection":        func(p *ProcessSpec) { p.Executor.ArtifactID = "unapproved-executor" },
		"absent_selection": func(p *ProcessSpec) { p.Executor = nil },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			changed := process.Clone()
			change(&changed)
			if err := binding.ValidateFor(binding.ImageDigest, changed); err == nil {
				t.Fatal("changed complete launch acquired original catalog authority")
			}
		})
	}
	if err := binding.ValidateFor("sha256:"+strings.Repeat("3", 64), process); err == nil {
		t.Fatal("different immutable image acquired original artifact authority")
	}
}

// TestExecutorBindingRequiresCompleteAuthority rejects unsupported protocols,
// incomplete artifact evidence and identities without a durable lease selector.
func TestExecutorBindingRequiresCompleteAuthority(t *testing.T) {
	_, binding := executorTestLaunch(t)
	cases := map[string]func(*ExecutorBinding){
		"version":           func(b *ExecutorBinding) { b.Version++ },
		"abi":               func(b *ExecutorBinding) { b.ABI = "executor-birth-v2" },
		"filter":            func(b *ExecutorBinding) { b.FilterFamily = "restricted-v1" },
		"lease":             func(b *ExecutorBinding) { b.IdentityLeaseID = "" },
		"executable_digest": func(b *ExecutorBinding) { b.ExecutableSHA256 = "" },
		"prefixed_digest":   func(b *ExecutorBinding) { b.ExecutableSHA256 = "sha256:" + b.ExecutableSHA256 },
		"launch_digest":     func(b *ExecutorBinding) { b.ProcessSHA256 = "" },
		"path_escape":       func(b *ExecutorBinding) { b.ExecutablePath = "/usr/../tmp/executor" },
		"root_path":         func(b *ExecutorBinding) { b.ExecutablePath = "/" },
		"root_identity":     func(b *ExecutorBinding) { b.UID = 0 },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			changed := binding
			change(&changed)
			if _, err := changed.EvidenceDigest(); err == nil {
				t.Fatal("incomplete or unsupported binding acquired an evidence digest")
			}
		})
	}
	cloned := binding.Clone()
	cloned.IdentityLeaseID = "another-lease"
	if *cloned == binding {
		t.Fatal("clone aliases original authority")
	}
}

// TestExecutorSelectionPreservesLegacyBytes ensures opting out keeps the exact
// legacy Process JSON and image-default behavior; cloning never inserts a mode.
func TestExecutorSelectionPreservesLegacyBytes(t *testing.T) {
	legacy := ProcessSpec{Argv: []string{"/bin/true"}}
	raw, err := json.Marshal(legacy.Clone())
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"argv":["/bin/true"],"termination":{}}` {
		t.Fatalf("legacy Process bytes changed: %s", raw)
	}
	if legacy.Executor.Clone() != nil || (*ExecutorBinding)(nil).Clone() != nil {
		t.Fatal("absent selection or binding acquired a default")
	}
	if err := (ProcessSpec{}).ValidateImageOverride(); err != nil {
		t.Fatal("legacy absent image argv rejected:", err)
	}
	process, _ := executorTestLaunch(t)
	clone := process.Clone()
	clone.Executor.ArtifactID = "other"
	clone.Environment[0].Value = "other"
	if reflect.DeepEqual(clone, process) || process.Executor.ArtifactID != "approved-executor" || process.Environment[0].Value != "C" {
		t.Fatal("cloning did not separate immutable launch input")
	}
	process.Argv = nil
	if err := process.ValidateImageOverride(); err == nil {
		t.Fatal("Executor acquired launch defaults from image config")
	}
}
